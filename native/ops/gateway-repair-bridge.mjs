#!/usr/bin/env bun
// Immutable gateway external-only repair bootstrap. The Rust supervisor launches
// this fixed file with the selected gateway release's checksum-pinned Bun.
import { lstat, readFile, readlink, realpath } from "node:fs/promises";
import { dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { loadEnvFile } from "node:process";

export const GATEWAY_ROOTS = Object.freeze({
  darwin: "/Users/nv/repos/ubiquity/ai.ubq.fi",
  linux: "/home/codex/repos/ubiquity/ai.ubq.fi",
});
export const GATEWAY_HOMES = Object.freeze({
  darwin: "/Users/nv",
  linux: "/home/codex",
});
const SHA40 = /^[0-9a-f]{40}$/;

const fail = (message) => {
  throw new Error(message);
};

export const parseBridgeArgs = (args) => {
  let apply = false;
  let json = false;
  let authJson = null;
  let kv = null;
  for (let index = 0; index < args.length; index += 1) {
    const arg = args[index];
    if (arg === "--apply") apply = true;
    else if (arg === "--json") json = true;
    else if (arg === "--auth-json" || arg === "--kv") {
      const value = args[index + 1];
      if (value === undefined || value.startsWith("--")) fail(`missing value for ${arg}`);
      if (arg === "--auth-json") {
        if (authJson !== null) fail("duplicate --auth-json");
        authJson = value;
      } else {
        if (kv !== null) fail("duplicate --kv");
        kv = value;
      }
      index += 1;
    } else fail(`unsupported bridge argument: ${arg}`);
  }
  if (!apply || !json || authJson === null || kv === null)
    fail("gateway repair bridge requires --apply --json --auth-json <leaf> --kv <database>");
  return Object.freeze({ apply, json, authJson, kv });
};

export const validateLeafAt = (home, leaf) => {
  if (!isAbsolute(leaf) || !isAbsolute(home)) fail("external leaf and home must be absolute");
  const allowed = new Set([join(home, ".codex/auth.json")]);
  if (!allowed.has(leaf)) fail("external leaf is not a fixed eligible consumer");
  return leaf;
};

export const validateLeaf = (platform, leaf) => {
  const home = GATEWAY_HOMES[platform];
  if (!home) fail("unsupported gateway platform");
  return validateLeafAt(home, leaf);
};

export const selectedRelease = async (root, frozen) => {
  const realRoot = await realpath(root);
  const releases = await realpath(join(realRoot, ".data/releases"));
  const current = join(realRoot, ".data/current");
  const target = frozen ?? (await readlink(current));
  const candidate = isAbsolute(target) ? target : resolve(dirname(current), target);
  const release = await realpath(candidate);
  const sha = release.slice(release.lastIndexOf(sep) + 1);
  if (!SHA40.test(sha) || dirname(release) !== releases)
    fail("gateway current selector escapes the immutable release directory");
  return { root: realRoot, release, sha };
};

const regular = async (path, label) => {
  const info = await lstat(path);
  if (!info.isFile() || info.isSymbolicLink()) fail(`${label} must be a regular file`);
  return info;
};

/** Resolve the gateway dotenv, allowing only the fixed project symlink chain. */
export const gatewayEnvFile = async (root) => {
  const realRoot = await realpath(root);
  const envFile = join(realRoot, ".env");
  let info;
  try {
    info = await lstat(envFile);
  } catch (error) {
    if (error instanceof Error && "code" in error && error.code === "ENOENT") return null;
    throw error;
  }
  let target;
  if (info.isSymbolicLink()) {
    const link = await readlink(envFile);
    target = resolve(dirname(envFile), link);
    if (target !== join(dirname(realRoot), ".env")) {
      fail("gateway dotenv symlink target is not the project dotenv");
    }
  } else if (info.isFile()) {
    target = envFile;
  } else {
    fail("gateway dotenv must be a regular file or the project symlink");
  }
  const resolved = await realpath(target);
  const final = await lstat(resolved);
  if (!final.isFile() || final.isSymbolicLink()) {
    fail("gateway dotenv target must be a regular file");
  }
  if (typeof process.getuid === "function" && final.uid !== process.getuid()) {
    fail("gateway dotenv must be owned by the current user");
  }
  if ((final.mode & 0o022) !== 0) fail("gateway dotenv must not be group/world writable");
  return resolved;
};

export const runBridge = async (argv, fixture = null) => {
  const parsed = parseBridgeArgs(argv);
  const platform = process.platform;
  if (!["darwin", "linux"].includes(platform)) fail("unsupported gateway platform");
  const root = fixture?.root ?? GATEWAY_ROOTS[platform];
  if (!root) fail("gateway root is unavailable");
  const realRoot = await realpath(root);
  if (fixture === null && realRoot !== GATEWAY_ROOTS[platform])
    fail("gateway root changed");
  const home = fixture?.home ?? GATEWAY_HOMES[platform];
  if (!home) fail("gateway home is unavailable");
  const realHome = await realpath(home);
  if (fixture === null && realHome !== GATEWAY_HOMES[platform])
    fail("gateway home changed");
  const leaf = validateLeafAt(realHome, parsed.authJson);
  await regular(leaf, "external leaf");
  const expectedKv = join(realRoot, ".data/kv-bun.sqlite3");
  if (parsed.kv !== expectedKv) fail("gateway repair database must be the fixed Bun store");
  await regular(expectedKv, "Bun KV database");
  let release;
  let sha;
  if (fixture?.release !== undefined) {
    release = await realpath(fixture.release);
    sha = release.slice(release.lastIndexOf(sep) + 1);
    if (!SHA40.test(sha)) fail("fixture release is not immutable");
  } else {
    ({ release, sha } = await selectedRelease(
      realRoot,
      process.env.WATCHDOG_GATEWAY_RELEASE,
    ));
  }
  const runtimeRoot = dirname(dirname(dirname(release)));
  const manifestFile = await regular(join(release, ".uos-release.json"), "release manifest");
  if (manifestFile.size > 256 * 1024) fail("release manifest is oversized");
  const manifest = JSON.parse(await readFile(join(release, ".uos-release.json"), "utf8"));
  if (
    manifest?.schema !== 3 ||
    manifest?.git_sha !== sha ||
    manifest?.platform !== platform ||
    manifest?.architecture !== "arm64" ||
    typeof manifest?.native_kv !== "object" ||
    manifest.native_kv === null
  ) fail("selected release manifest identity is invalid");
  const runtimeModule = await import(pathToFileURL(join(release, "ops/bun-runtime.ts")).href);
  const artifact = runtimeModule.selectedRuntime();
  if (JSON.stringify(artifact) !== JSON.stringify(manifest.runtime))
    fail("selected release runtime pin is invalid");
  const runtime = runtimeModule.runtimePath(runtimeRoot, artifact);
  await runtimeModule.verifyRuntimeBinary(runtime, artifact);
  if ((await realpath(process.execPath)) !== (await realpath(runtime)))
    fail("gateway bridge is not running the selected pinned Bun");
  const releaseModule = await import(pathToFileURL(join(release, "ops/release-artifact.ts")).href);
  const verified = await releaseModule.verifyReleasePayload(release, sha);
  const nativeModule = await import(pathToFileURL(join(release, "src/storage/native-addon.ts")).href);
  const nativeRelease = await import(pathToFileURL(join(release, "ops/native-kv-release.ts")).href);
  nativeModule.prepareNativeKvBackend(
    nativeRelease.nativeKvReleaseBinding(release, verified.native_kv),
  );
  for (const name of ["BUN_OPTIONS", "NODE_OPTIONS", "NODE_PATH", "BUN_CONFIG", "BUN_INSTALL"])
    delete process.env[name];
  const envFile = await gatewayEnvFile(realRoot);
  if (envFile !== null) loadEnvFile(envFile);
  const repairModule = await import(
    pathToFileURL(join(release, "scripts/codex-external-auth-repair.ts")).href
  );
  const hooks = {};
  if (fixture?.external !== undefined) hooks.external = fixture.external;
  if (fixture?.output !== undefined) hooks.output = fixture.output;
  return await repairModule.runExternalNativeRepair(
    ["--apply", "--json", "--auth-json", leaf, "--kv", expectedKv],
    hooks,
  );
};

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  try {
    process.exit(await runBridge(process.argv.slice(2)));
  } catch (error) {
    console.error(
      `gateway-repair-bridge: ${error instanceof Error ? error.message : String(error)}`,
    );
    process.exit(2);
  }
}
