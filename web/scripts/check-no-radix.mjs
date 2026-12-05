#!/usr/bin/env node
// Radix 依赖检查：PRD 与设计文档要求前端禁止使用 Radix UI（统一走 Base UI）。
//
// 检查范围：package.json 的 dependencies / devDependencies / peerDependencies，
// 以及 pnpm-lock.yaml 里出现的 @radix-ui/* 条目（防止间接依赖把 Radix 带进来）。
//
// 用法：node scripts/check-no-radix.mjs

import { readFileSync, existsSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const offenders = [];

const pkgPath = join(root, "package.json");
if (existsSync(pkgPath)) {
  const pkg = JSON.parse(readFileSync(pkgPath, "utf8"));
  for (const field of ["dependencies", "devDependencies", "peerDependencies", "optionalDependencies"]) {
    for (const name of Object.keys(pkg[field] ?? {})) {
      if (name.startsWith("@radix-ui/")) {
        offenders.push(`package.json:${field} → ${name}`);
      }
    }
  }
}

for (const lockName of ["pnpm-lock.yaml", "package-lock.json", "yarn.lock"]) {
  const lockPath = join(root, lockName);
  if (!existsSync(lockPath)) continue;
  const text = readFileSync(lockPath, "utf8");
  const matches = text.match(/@radix-ui\/[a-z0-9-]+/gi) ?? [];
  for (const name of new Set(matches)) {
    offenders.push(`${lockName} → ${name}`);
  }
}

if (offenders.length > 0) {
  console.error("检测到 Radix UI 依赖，前端必须只使用 Base UI：");
  for (const item of offenders) {
    console.error(`  - ${item}`);
  }
  process.exit(1);
}

console.log("OK: No Radix UI found");
