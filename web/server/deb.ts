// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Nitro route wrapper for /deb/** (see server/deb-proxy.ts).
import { defineHandler } from "nitro";
import { handleDebProxy } from "./deb-proxy.ts";

export default defineHandler((event) => handleDebProxy(event.req));
