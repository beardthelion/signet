#!/usr/bin/env bun

// The `signet-check` command. Plain JavaScript on purpose: see require-bun.js.
import { requireBun } from './require-bun.js'

requireBun('signet-check')
await import('./signet-check.ts')
