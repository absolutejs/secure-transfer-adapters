import { expect, test } from "bun:test";
import { Type } from "typebox";
import { manifest } from "../src/manifest";

test("manifest settings are a typebox 1.x object schema", () => {
  expect(Type.IsObject(manifest.settings)).toBe(true);
});

test("every manifest tool input is a typebox 1.x schema", () => {
  const tools: ReadonlyArray<{ name: string; input: unknown }> =
    "tools" in manifest && Array.isArray(manifest.tools) ? manifest.tools : [];
  for (const tool of tools) {
    expect({
      name: tool.name,
      typebox: Type.IsObject(tool.input) || Type.IsUnion(tool.input),
    }).toEqual({ name: tool.name, typebox: true });
  }
});
