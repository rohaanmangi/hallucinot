import { spawn } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const rootDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const windows = process.platform === "win32";
const managedProcesses = new Set();
const defaultSettings = {
  BACKEND_HOST: "127.0.0.1",
  BACKEND_PORT: "8000",
  FRONTEND_PORT: "3000",
  BACKEND_URL: "http://127.0.0.1:8000",
};

let composeWasRunning = false;
let composeStartAttempted = false;
let shutdownPromise;
let requestedExitCode;

function readLocalSettings() {
  const settings = { ...defaultSettings };
  const allowed = new Set(Object.keys(defaultSettings));
  const envFile = path.join(rootDir, ".env");

  if (existsSync(envFile)) {
    for (const line of readFileSync(envFile, "utf8").split(/\r?\n/u)) {
      const match = line.match(/^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$/u);
      if (!match || !allowed.has(match[1]) || process.env[match[1]] !== undefined) {
        continue;
      }

      const value = match[2].replace(/^(?:"(.*)"|'(.*)')$/u, (_whole, double, single) => double ?? single);
      settings[match[1]] = value;
    }
  }

  for (const key of allowed) {
    if (process.env[key] !== undefined) {
      settings[key] = process.env[key];
    }
  }

  for (const key of ["BACKEND_PORT", "FRONTEND_PORT"]) {
    const port = Number(settings[key]);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      throw new Error(`${key} must be an integer between 1 and 65535.`);
    }
    settings[key] = String(port);
  }

  return settings;
}

function launch(name, command, args, options = {}) {
  const child = spawn(command, args, {
    cwd: options.cwd ?? rootDir,
    env: options.env ?? process.env,
    stdio: options.capture ? ["ignore", "pipe", "inherit"] : "inherit",
    shell: false,
    detached: !windows,
    windowsHide: true,
  });

  let stdout = "";
  if (options.capture) {
    child.stdout.setEncoding("utf8");
    child.stdout.on("data", (chunk) => {
      stdout += chunk;
    });
  }

  managedProcesses.add(child);
  child.once("close", () => managedProcesses.delete(child));

  const closed = new Promise((resolve, reject) => {
    child.once("error", (error) => {
      managedProcesses.delete(child);
      reject(new Error(`Could not start ${name}: ${error.message}`));
    });
    child.once("close", (code, signal) => resolve({ code, signal, stdout }));
  });

  return { child, closed, name };
}

async function runChecked(name, command, args, options = {}) {
  const processInfo = launch(name, command, args, options);
  const result = await processInfo.closed;
  if (result.code !== 0) {
    throw new Error(`${name} exited with ${result.signal ?? `code ${result.code}`}.`);
  }
  return result.stdout;
}

function waitForClose(child, timeoutMs) {
  if (child.exitCode !== null || child.signalCode !== null) {
    return Promise.resolve();
  }

  return new Promise((resolve) => {
    const timer = setTimeout(resolve, timeoutMs);
    child.once("close", () => {
      clearTimeout(timer);
      resolve();
    });
  });
}

async function forceStop(child) {
  if (child.exitCode !== null || child.signalCode !== null || !child.pid) {
    return;
  }

  if (windows) {
    await new Promise((resolve) => {
      const killer = spawn("taskkill.exe", ["/PID", String(child.pid), "/T", "/F"], {
        stdio: "ignore",
        windowsHide: true,
      });
      killer.once("error", resolve);
      killer.once("close", resolve);
      setTimeout(resolve, 5000).unref();
    });
    return;
  }

  try {
    process.kill(-child.pid, "SIGKILL");
  } catch {
    // The process group may already have exited.
  }
}

async function stopProcesses() {
  const processes = [...managedProcesses];

  for (const child of processes) {
    if (child.exitCode !== null || child.signalCode !== null || !child.pid) {
      continue;
    }

    try {
      if (!windows) {
        process.kill(-child.pid, "SIGTERM");
      }
    } catch {
      // The process may have exited between the state check and signal.
    }
  }

  await Promise.all(processes.map((child) => waitForClose(child, 5000)));
  await Promise.all(processes.map(forceStop));
}

async function stopComposeIfStarted() {
  if (!composeStartAttempted || composeWasRunning) {
    return;
  }

  try {
    await runChecked("PostgreSQL shutdown", "docker", ["compose", "stop", "postgres"]);
  } catch (error) {
    console.error(`Could not stop the PostgreSQL Compose service cleanly: ${error.message}`);
    requestedExitCode ??= 1;
  }
}

function requestShutdown(exitCode) {
  requestedExitCode ??= exitCode;
  shutdownPromise ??= (async () => {
    await stopProcesses();
    await stopComposeIfStarted();
  })();
  return shutdownPromise;
}

function sanitizedFrontendEnvironment(port, backendUrl) {
  const safeNames = new Set([
    "PATH",
    "Path",
    "PATHEXT",
    "SystemRoot",
    "WINDIR",
    "COMSPEC",
    "TEMP",
    "TMP",
    "TMPDIR",
    "HOME",
    "USERPROFILE",
    "HOMEDRIVE",
    "HOMEPATH",
    "APPDATA",
    "LOCALAPPDATA",
    "PROGRAMDATA",
    "LANG",
    "BACKEND_URL",
  ]);
  const env = {};

  for (const [key, value] of Object.entries(process.env)) {
    if (safeNames.has(key) || key.startsWith("NEXT_PUBLIC_")) {
      env[key] = value;
    }
  }

  env.NODE_ENV = "development";
  env.NEXT_TELEMETRY_DISABLED = "1";
  env.PORT = port;
  env.BACKEND_URL = backendUrl;
  return env;
}

async function main() {
  process.on("SIGINT", () => void requestShutdown(130));
  process.on("SIGTERM", () => void requestShutdown(143));
  process.on("SIGBREAK", () => void requestShutdown(131));

  try {
    const settings = readLocalSettings();
    const nextCli = path.join(rootDir, "frontend", "node_modules", "next", "dist", "bin", "next");
    const python = windows
      ? path.join(rootDir, "backend", ".venv", "Scripts", "python.exe")
      : path.join(rootDir, "backend", ".venv", "bin", "python");

    if (!existsSync(python)) {
      throw new Error("The backend virtual environment is missing. Run `uv sync` in backend first.");
    }
    if (!existsSync(nextCli)) {
      throw new Error("Frontend dependencies are missing. Run `npm install` in frontend first.");
    }

    const runningId = await runChecked(
      "PostgreSQL status check",
      "docker",
      ["compose", "ps", "--status", "running", "--quiet", "postgres"],
      { capture: true },
    );
    composeWasRunning = runningId.trim().length > 0;
    composeStartAttempted = true;
    await runChecked("PostgreSQL startup/readiness", "docker", [
      "compose",
      "up",
      "-d",
      "--wait",
      "--wait-timeout",
      "60",
      "postgres",
    ]);

    console.log("PostgreSQL is healthy. Starting the backend and frontend.");
    const backend = launch("FastAPI backend", "uv", [
      "run",
      "--project",
      ".",
      "--locked",
      "--no-sync",
      "python",
      "-m",
      "app",
    ], { cwd: path.join(rootDir, "backend") });
    const frontend = launch(
      "Next.js frontend",
      process.execPath,
      [nextCli, "dev", "--hostname", "127.0.0.1", "--port", settings.FRONTEND_PORT],
      {
        cwd: path.join(rootDir, "frontend"),
        env: sanitizedFrontendEnvironment(settings.FRONTEND_PORT, settings.BACKEND_URL),
      },
    );

    const firstExit = await Promise.race([
      backend.closed.then((result) => ({ ...result, name: backend.name })),
      frontend.closed.then((result) => ({ ...result, name: frontend.name })),
    ]);

    if (!shutdownPromise) {
      const code = firstExit.code === 0 ? 0 : firstExit.code ?? 1;
      console.error(`${firstExit.name} exited unexpectedly with ${firstExit.signal ?? `code ${code}`}.`);
      await requestShutdown(code || 1);
    } else {
      await shutdownPromise;
    }
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    console.error(`Development startup failed: ${message}`);
    await requestShutdown(1);
  } finally {
    process.exitCode = requestedExitCode ?? 0;
  }
}

await main();
