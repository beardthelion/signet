#!/usr/bin/env bun

// The `signet` command. Plain JavaScript on purpose: see require-bun.js.
import { requireBun } from './require-bun.js'

requireBun('signet')
await import('./signet.ts')
