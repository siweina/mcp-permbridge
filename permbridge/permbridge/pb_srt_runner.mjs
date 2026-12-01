#!/usr/bin/env node
/**
 * Thin Node wrapper around @anthropic-ai/sandbox-runtime (srt) for permbridge.
 *
 * Keeps proxy violation telemetry inside an out-of-band JSONL file populated from
 * SandboxManager.getSandboxViolationStore(), eliminating `--debug` and preventing
 * sandboxed MCP servers from spoofing `[SandboxDebug]` lines over shared stderr.
 *
 * CRITICAL: stdout is reserved exclusively for wrapped MCP JSON-RPC traffic.
 * Never call console.log() in this file.
 */
import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { spawn } from 'node:child_process';
import { pathToFileURL } from 'node:url';

const KILL_GRACE_MS = 2000;

function posixQuote(args) {
  return args
    .map((a) => "'" + String(a).replace(/'/g, "'\"'\"'") + "'")
    .join(' ');
}

function parseArgs(argv) {
  let settingsPath = null;
  let violationLogPath = null;
  let srtEntryPath = null;
  let cmdStart = -1;

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--') {
      cmdStart = i + 1;
      break;
    }
    if (arg === '--settings' && i + 1 < argv.length) {
      settingsPath = argv[++i];
    } else if (arg === '--violation-log' && i + 1 < argv.length) {
      violationLogPath = argv[++i];
    } else if (arg === '--srt-entry' && i + 1 < argv.length) {
      srtEntryPath = argv[++i];
    } else {
      throw new Error(`Unknown or incomplete option: ${arg}`);
    }
  }

  if (!settingsPath) {
    throw new Error('Missing required --settings <path>');
  }
  if (cmdStart < 0 || cmdStart >= argv.length) {
    throw new Error('Missing command after --');
  }
  return {
    settingsPath,
    violationLogPath,
    srtEntryPath,
    cmdArgs: argv.slice(cmdStart),
  };
}

async function loadSrtModule(explicitEntry) {
  const candidates = [];
  if (explicitEntry) {
    candidates.push(explicitEntry);
  }
  candidates.push('/usr/local/lib/node_modules/@anthropic-ai/sandbox-runtime/dist/index.js');

  for (const cand of candidates) {
    if (cand && fs.existsSync(cand)) {
      return await import(pathToFileURL(path.resolve(cand)).href);
    }
  }
  return await import('@anthropic-ai/sandbox-runtime');
}

function parseViolationLine(line) {
  const raw = String(line ?? '');
  let m = /^deny\s+network-outbound\s+(.+?):(\d+)\s*\((.+)\)$/.exec(raw);
  if (m) {
    return {
      kind: 'network-outbound',
      host: m[1],
      port: Number(m[2]),
      reason: m[3],
      status: 403,
    };
  }
  m = /^deny\s+socks-tunnel\s+(.+?):(\d+)\s*\((.+)\)$/.exec(raw);
  if (m) {
    return {
      kind: 'socks-tunnel',
      host: m[1],
      port: Number(m[2]),
      reason: m[3],
      status: 403,
    };
  }
  m = /^deny\s+http-request\s+(\S+)\s+(\S+)\s*\((.+)\)$/.exec(raw);
  if (m) {
    let host = null;
    let port = null;
    try {
      const u = new URL(m[2]);
      host = u.hostname || null;
      port = u.port ? Number(u.port) : (u.protocol === 'https:' ? 443 : (u.protocol === 'http:' ? 80 : null));
    } catch {
      const hm = /^(?:https?:\/\/)?([^/:]+)(?::(\d+))?/i.exec(m[2]);
      if (hm) {
        host = hm[1] || null;
        port = hm[2] ? Number(hm[2]) : null;
      }
    }
    return {
      kind: 'http-request',
      method: m[1],
      url: m[2],
      host,
      port,
      reason: m[3],
      status: 403,
    };
  }
  return {
    kind: 'other',
    host: null,
    port: null,
    reason: raw,
    status: 403,
  };
}

async function main() {
  let opts;
  try {
    opts = parseArgs(process.argv.slice(2));
  } catch (err) {
    console.error(`[pb_srt_runner] ${err instanceof Error ? err.message : String(err)}`);
    process.exit(2);
  }

  let runtimeConfig;
  try {
    const rawText = fs.readFileSync(opts.settingsPath, 'utf-8');
    const rawJson = JSON.parse(rawText);
    const srtMod = await loadSrtModule(opts.srtEntryPath);
    const { SandboxManager, SandboxRuntimeConfigSchema } = srtMod;
    if (!SandboxManager || !SandboxRuntimeConfigSchema) {
      throw new Error('Loaded srt module does not export SandboxManager/SandboxRuntimeConfigSchema');
    }
    runtimeConfig = SandboxRuntimeConfigSchema.parse(rawJson);

    if (opts.violationLogPath) {
      fs.mkdirSync(path.dirname(path.resolve(opts.violationLogPath)), { recursive: true });
    }

    const interrupted = new AbortController();
    const onPreSpawnSignal = (sig) => interrupted.abort(new Error(`interrupted by ${sig}`));
    process.once('SIGINT', onPreSpawnSignal);
    process.once('SIGTERM', onPreSpawnSignal);

    await SandboxManager.initialize(runtimeConfig, undefined, false);
    const store = SandboxManager.getSandboxViolationStore();

    let lastTotal = store.getTotalCount();
    const flushViolations = (all) => {
      if (!opts.violationLogPath) {
        return;
      }
      const total = store.getTotalCount();
      const delta = total - lastTotal;
      if (delta <= 0) {
        return;
      }
      lastTotal = total;
      const list = Array.isArray(all) ? all : store.getViolations();
      const freshCount = Math.min(delta, list.length);
      if (freshCount <= 0) {
        return;
      }
      const fresh = list.slice(list.length - freshCount);
      let chunk = '';
      for (const item of fresh) {
        const parsed = parseViolationLine(item?.line ?? '');
        const rec = {
          source: 'srt_violation_store',
          line: item?.line ?? '',
          timestamp: item?.timestamp ?? null,
          ...parsed,
        };
        chunk += JSON.stringify(rec) + '\n';
      }
      if (chunk) {
        fs.appendFileSync(opts.violationLogPath, chunk, { encoding: 'utf-8', mode: 0o600 });
      }
    };

    const unsubscribe = store.subscribe((all) => {
      try {
        flushViolations(all);
      } catch (e) {
        console.error(`[pb_srt_runner] failed to write violation log: ${e instanceof Error ? e.message : String(e)}`);
      }
    });

    const commandId = 'pb-' + crypto.randomBytes(12).toString('base64url');
    const commandStr = posixQuote(opts.cmdArgs);
    const wrappedCommand = await SandboxManager.wrapWithSandbox(
      commandStr,
      undefined,
      undefined,
      interrupted.signal,
      { commandId }
    );

    interrupted.signal.throwIfAborted();
    process.off('SIGINT', onPreSpawnSignal);
    process.off('SIGTERM', onPreSpawnSignal);

    const child = spawn(wrappedCommand, {
      shell: true,
      stdio: 'inherit',
    });

    const forwardSignal = (sig) => {
      try {
        child.kill(sig);
      } catch {
        // ignore if already exited
      }
      if (sig === 'SIGTERM' || sig === 'SIGINT') {
        setTimeout(() => {
          try {
            child.kill('SIGKILL');
          } catch {
            // ignore
          }
        }, KILL_GRACE_MS).unref();
      }
    };
    process.on('SIGINT', forwardSignal);
    process.on('SIGTERM', forwardSignal);

    child.on('error', async (err) => {
      console.error(`[pb_srt_runner] failed to start wrapped command: ${err.message}`);
      try {
        unsubscribe();
        flushViolations(store.getViolations());
        SandboxManager.cleanupAfterCommand();
        await SandboxManager.reset().catch(() => {});
      } catch {
        // ignore
      }
      process.exit(1);
    });

    child.on('exit', async (code, signal) => {
      try {
        unsubscribe();
        flushViolations(store.getViolations());
      } catch (e) {
        console.error(`[pb_srt_runner] final violation flush error: ${e instanceof Error ? e.message : String(e)}`);
      }
      try {
        SandboxManager.cleanupAfterCommand();
        await SandboxManager.reset().catch(() => {});
      } catch {
        // ignore
      }
      if (signal) {
        if (signal === 'SIGINT' || signal === 'SIGTERM') {
          process.exit(0);
        }
        console.error(`[pb_srt_runner] wrapped process killed by signal: ${signal}`);
        process.exit(1);
      }
      process.exit(code ?? 0);
    });
  } catch (err) {
    console.error(`[pb_srt_runner] ${err instanceof Error ? err.message : String(err)}`);
    try {
      const srtMod = await loadSrtModule(opts.srtEntryPath);
      await srtMod.SandboxManager?.reset?.().catch(() => {});
    } catch {
      // ignore
    }
    process.exit(1);
  }
}

main();
