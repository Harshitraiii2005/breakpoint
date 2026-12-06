// node run.mjs <dir> <out.json>: eslint-plugin-security's recommended rules over every JS/TS file under <dir>.
import { writeFileSync } from "node:fs";
import { ESLint } from "eslint";
import security from "eslint-plugin-security";
import tseslint from "typescript-eslint";

const [cwd, out] = process.argv.slice(2);
const eslint = new ESLint({
  cwd,
  overrideConfigFile: true,
  errorOnUnmatchedPattern: false,
  overrideConfig: [
    { ignores: ["**/node_modules/**", "**/dist/**", "**/build/**", "**/.next/**", "**/*.min.js"] },
    {
      files: ["**/*.{js,jsx,mjs,cjs,ts,tsx}"],
      languageOptions: { parser: tseslint.parser, parserOptions: { ecmaFeatures: { jsx: true } } },
      linterOptions: { reportUnusedDisableDirectives: "off", noInlineConfig: true },
      plugins: { security },
      rules: security.configs.recommended.rules,
    },
  ],
});
const results = await eslint.lintFiles(["."]);
writeFileSync(out, JSON.stringify(results.map((r) => ({ file: r.filePath, messages: r.messages.map((m) => ({ rule: m.ruleId, line: m.line, msg: m.message, fatal: !!m.fatal })) }))));
