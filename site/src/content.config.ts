import { defineCollection } from "astro:content";
import { docsLoader } from "./lib/docs-split";

const docs = defineCollection({ loader: docsLoader });

export const collections = { docs };
