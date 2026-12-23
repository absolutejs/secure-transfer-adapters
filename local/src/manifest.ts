import { defineManifest } from "@absolutejs/manifest";
import { Type } from "typebox";

export const manifest = defineManifest<{ id?: string; root?: string }>()({
  contract: 2,
  requires: {
    peers: [{ name: "@absolutejs/secure-transfer", range: ">=0.5.0 <0.6" }],
  },
  discovery: {
    audiences: ["app-developers", "security-teams"],
    intents: [
      "store encrypted transfer records on a local filesystem",
      "run repeatable orphan ciphertext cleanup drills",
      "persist protected resumable upload receipts with local leases",
    ],
    keywords: [
      "secure transfer",
      "local filesystem",
      "atomic create",
      "expiry sweep",
    ],
    protocols: ["atomic hard-link record creation"],
  },
  identity: {
    accent: "#0f766e",
    category: "security",
    description:
      "Atomic local-filesystem storage adapter with bounded expiry sweeps for AbsoluteJS secure transfer.",
    docsUrl:
      "https://github.com/absolutejs/secure-transfer-adapters/tree/main/local",
    name: "@absolutejs/secure-transfer-local",
    tagline: "Keep encrypted transfer records local and collision-safe.",
  },
  settings: Type.Object(
    {
      id: Type.Optional(Type.String({ minLength: 1, title: "Store ID" })),
      root: Type.Optional(
        Type.String({ minLength: 1, title: "Private storage directory" }),
      ),
    },
    { additionalProperties: false },
  ),
  wiring: [],
});
