import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { runInNewContext } from "node:vm";

const source = readFileSync(new URL("../ui/protection.js", import.meta.url), "utf8");
const summary = runInNewContext(source + "\nprotectionSummary");
const tun = { platform: "windows", mode: "tun", running: true, kill_switch_requested: true };

test("firewall warnings survive unrelated VPN notices and disappear on recovery", () => {
  for (const state of ["failed", "partial", "unverified"]) {
    const info = summary({ ...tun, kill_switch_status: state, notice: "VPN" });
    assert.equal(info.warning, true);
    assert.match(info.message, /Kill switch/);
  }
  const active = summary({ ...tun, kill_switch_status: "active" });
  assert.equal(active.warning, false);
  assert.equal(active.message, "");
  const idle = summary({ ...tun, running: false, kill_switch_status: "off" });
  assert.match(idle.firewall, /при подключении/);
  assert.match(idle.dns, /не активен/);
});

test("split routing, domestic rules and proxy fallback use the active mode", () => {
  const split = { app_mode: "include", apps_include: ["a.exe"] };
  const selected = summary(tun, { split });
  assert.match(selected.traffic, /Выбранные/);
  assert.match(selected.dns, /напрямую/);
  const excluded = summary(tun, { split: { app_mode: "exclude", apps_exclude: ["a.exe"] } });
  assert.match(excluded.dns, /исключений/);
  const domestic = summary({ ...tun, domestic: true }, { split: { ru_direct: true } });
  assert.match(domestic.traffic, /по умолчанию/);
  const fallback = summary({ ...tun, mode: "proxy", mixed_port: 8080 }, { mode: "tun", split });
  assert.match(fallback.traffic, /127\.0\.0\.1:8080.*без пароля/);
  assert.match(fallback.dns, /прокси/);
});

test("Android sharing requires a running listener, even when the preference is on", () => {
  const android = { platform: "android", running: true, sharing_port: 2080 };
  const settings = { allow_lan: true };
  assert.match(summary(android, settings).message, /без пароля.*2080/);
  assert.match(summary({ ...android, sharing_port: 0 }, settings).message, /не активна/);
  assert.equal(summary({ ...android, paused: true }, settings).message, "");
  assert.equal(summary({ ...android, running: false }, settings).message, "");
});

test("AdGuard DNS ad blocking is reflected in DNS status only when enabled and live", () => {
  assert.doesNotMatch(summary(tun, { block_ads: false }).dns, /AdGuard/);
  assert.match(summary(tun, { block_ads: true }).dns, /AdGuard DNS/);
  assert.doesNotMatch(summary({ ...tun, running: false }, { block_ads: true }).dns, /AdGuard/);
});
