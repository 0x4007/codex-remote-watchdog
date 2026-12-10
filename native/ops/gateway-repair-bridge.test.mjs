import assert from "node:assert/strict";
import { mkdtemp, mkdir, realpath, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import {
  GATEWAY_HOMES,
  gatewayEnvFile,
  parseBridgeArgs,
  selectedRelease,
  validateLeaf,
  validateLeafAt,
} from "./gateway-repair-bridge.mjs";

const sha = "a".repeat(40);
const platform = process.platform;

test("bridge grammar accepts only the exact external-only flags", () => {
  assert.deepEqual(
    parseBridgeArgs(["--apply", "--json", "--auth-json", join(GATEWAY_HOMES[platform], ".codex/auth.json"), "--kv", "/fixed/kv"]),
    {
      apply: true,
      json: true,
      authJson: join(GATEWAY_HOMES[platform], ".codex/auth.json"),
      kv: "/fixed/kv",
    },
  );
  for (const bad of [
    ["--json", "--auth-json", "/leaf", "--kv", "/kv"],
    ["--apply", "--json", "--help"],
    ["--apply", "--json", "--auth-json", "/leaf", "--kv", "/kv", "--managed"],
    ["--apply", "--json", "--auth-json", "/leaf", "--auth-json", "/other", "--kv", "/kv"],
  ]) assert.throws(() => parseBridgeArgs(bad));
});

test("only the primary external leaf is admitted", () => {
  assert.equal(
    validateLeaf(platform, join(GATEWAY_HOMES[platform], ".codex/auth.json")),
    join(GATEWAY_HOMES[platform], ".codex/auth.json"),
  );
  assert.throws(() => validateLeaf(platform, "/tmp/auth.json"));
  assert.throws(() => validateLeaf(platform, join(GATEWAY_HOMES[platform], ".codex-pavlovcik/auth.json")));
  assert.throws(() => validateLeaf(platform, join(GATEWAY_HOMES[platform], ".codex-ubiquity/auth.json")));
  const fixtureHome = "/tmp/gateway-fixture-home";
  assert.equal(
    validateLeafAt(fixtureHome, join(fixtureHome, ".codex/auth.json")),
    join(fixtureHome, ".codex/auth.json"),
  );
  assert.throws(() => validateLeafAt(fixtureHome, join(GATEWAY_HOMES[platform], ".codex/auth.json")));
  assert.throws(() => validateLeafAt(fixtureHome, join(fixtureHome, ".codex-ubiquity/auth.json")));
});

test("selector resolves once inside the immutable release directory", async () => {
  const root = await mkdtemp(join(tmpdir(), "gateway-bridge-test-"));
  await mkdir(join(root, ".data/releases", sha), { recursive: true });
  await writeFile(join(root, ".data/release-fixture"), "fixture");
  await symlink(join("releases", sha), join(root, ".data/current"));
  const selected = await selectedRelease(root);
  const realRoot = await realpath(root);
  assert.equal(selected.sha, sha);
  assert.equal(selected.release, join(realRoot, ".data/releases", sha));
});

test("gateway dotenv accepts only the fixed project symlink chain", async () => {
  const fixture = await mkdtemp(join(tmpdir(), "gateway-env-test-"));
  const gateway = join(fixture, "gateway");
  await mkdir(gateway);
  const projectEnv = join(fixture, ".env");
  await writeFile(projectEnv, "TOKEN=fixture\n", { mode: 0o600 });
  await symlink("../.env", join(gateway, ".env"));
  assert.equal(await gatewayEnvFile(await realpath(gateway)), await realpath(projectEnv));

  const other = join(fixture, "other.env");
  await writeFile(other, "TOKEN=other\n", { mode: 0o600 });
  const gateway2 = join(fixture, "gateway2");
  await mkdir(gateway2);
  await symlink("../other.env", join(gateway2, ".env"));
  await assert.rejects(async () => gatewayEnvFile(await realpath(gateway2)), /symlink target/);
});
