import { createHash } from "node:crypto";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { build } from "esbuild";

const root = new URL(".", import.meta.url);
const { outputFiles } = await build({
  absWorkingDir: fileURLToPath(root),
  entryPoints: ["main.mjs"],
  bundle: true,
  format: "esm",
  platform: "node",
  target: "node24",
  minify: true,
  legalComments: "inline",
  write: false,
});
if (process.argv[2] === "--bundle") {
  await mkdir(new URL("dist/", root), { recursive: true });
  await writeFile(new URL("dist/main.mjs", root), outputFiles[0].contents);
  process.exit(0);
}
const image = "node:24-alpine";
const bundle = Buffer.from(outputFiles[0].contents).toString("base64");
if (bundle.length > 95000) throw new Error("Auth bundle is too large for a single container environment entry");
const block = {
  version: 1,
  type: "component",
  name: "stackhub-auth",
  path: "/",
  hash: createHash("md5").update(`/${image}`).digest("hex"),
  rank: 1,
  image: { name: image },
  command: ["/bin/sh"],
  args: ["-ec", 'umask 077; printf "%s" "\\$STACK_AUTH_BUNDLE" | base64 -d > /tmp/stackhub-auth.mjs; unset STACK_AUTH_BUNDLE; exec node /tmp/stackhub-auth.mjs'],
  env: [
    { key: "com.microstacks.block.bind", value: "true" },
    { key: "STACK_AUTH_BUNDLE", value: bundle },
  ],
  endpoints: [{ port: 8788, virtual: 80, protocol: "tcp" }],
  mode: "absolute",
  health: { disabled: true },
};
for (const [file, spec] of [
  [".block", block],
  [".stack", { ...block, type: "gateway" }],
]) {
  const destination = new URL(file, root);
  const rendered = JSON.stringify(spec, null, 2) + "\n";
  if (process.argv[2] === "--check") {
    if (await readFile(destination, "utf8") !== rendered) throw new Error("Run npm run block to regenerate the manifests");
  } else {
    await writeFile(destination, rendered);
  }
}
