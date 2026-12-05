// ESLint 扁平配置。
//
// eslint-config-next 16 直接导出扁平配置数组（Linter.Config[]），
// 不再需要 @eslint/eslintrc 的 FlatCompat 包装（用它会触发循环引用报错）。

import nextCoreWebVitals from "eslint-config-next/core-web-vitals";
import nextTypescript from "eslint-config-next/typescript";

const eslintConfig = [
  {
    ignores: [".next/**", "out/**", "node_modules/**", "next-env.d.ts"],
  },
  ...nextCoreWebVitals,
  ...nextTypescript,
];

export default eslintConfig;
