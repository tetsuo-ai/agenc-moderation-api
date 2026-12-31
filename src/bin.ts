#!/usr/bin/env node
import { startServer } from "./server.js";

startServer().catch(() => {
  console.error("Could not start the moderation service.");
  process.exit(1);
});
