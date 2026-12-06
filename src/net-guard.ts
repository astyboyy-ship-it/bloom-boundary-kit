import dgram from "node:dgram";
import dns from "node:dns";
import http from "node:http";
import http2 from "node:http2";
import https from "node:https";
import net from "node:net";
import tls from "node:tls";

/**
 * Network traps, armed before any engine module is loaded: every way this process could open a connection,
 * resolve a name or send a datagram is replaced with a function that records the attempt and throws. The run then
 * reports how many attempts there were; the answer must be zero.
 *
 * Child processes are outside this process: the Bloom Gate CLI and git run as children. Bloom Gate has no network
 * code (the kit's tests read its source to check), and git is only ever given local commands.
 */
export type NetGuard = { readonly calls: string[]; disarm(): void };

type Patch = { obj: Record<string, unknown>; key: string; orig: unknown };

export function armNetGuard(): NetGuard {
  const calls: string[] = [];
  const patches: Patch[] = [];
  const trap = (obj: object, key: string, label: string) => {
    const o = obj as Record<string, unknown>;
    if (typeof o[key] !== "function") return;
    patches.push({ obj: o, key, orig: o[key] });
    o[key] = () => {
      calls.push(label);
      throw new Error(`bloom-boundary-kit: network call blocked (${label})`);
    };
  };
  for (const k of ["connect", "createConnection"]) trap(net, k, `net.${k}`);
  trap(net.Socket.prototype, "connect", "net.Socket.connect");
  trap(tls, "connect", "tls.connect");
  for (const k of ["request", "get"]) {
    trap(http, k, `http.${k}`);
    trap(https, k, `https.${k}`);
  }
  trap(http2, "connect", "http2.connect");
  for (const k of ["lookup", "resolve", "resolve4", "resolve6", "resolveAny", "resolveMx", "resolveTxt", "resolveSrv", "resolveCname", "reverse"]) trap(dns, k, `dns.${k}`);
  for (const k of ["lookup", "resolve", "resolve4", "resolve6", "resolveAny"]) trap(dns.promises, k, `dns.promises.${k}`);
  trap(dgram, "createSocket", "dgram.createSocket");
  trap(globalThis, "fetch", "fetch");
  trap(globalThis, "WebSocket", "WebSocket");
  return {
    calls,
    disarm() {
      for (const p of patches.reverse()) p.obj[p.key] = p.orig;
      patches.length = 0;
    },
  };
}
