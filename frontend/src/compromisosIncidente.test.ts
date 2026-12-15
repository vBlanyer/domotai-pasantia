import { describe, it, expect } from "vitest"
import { comprometidosDeIncidente } from "./datos"
import type { CompromisoActivo } from "@/api"

const comp = (c: Partial<CompromisoActivo>): CompromisoActivo => ({ activo: "x", estado: "posiblemente_comprometido", ...c }) as CompromisoActivo

describe("comprometidosDeIncidente (D9)", () => {
  it("un equipo atacado que este bloque dejó comprometido sale con la señal del bloque", () => {
    const atm = comp({ activo: "atm", ip: "10.210.0.10", desde: "2026-12-15T19:39:11Z",
      disparadores: [{ id_decision: "BCO-0016", clase: "vp_acceso_consumado", origen_ip: "198.51.100.10", ts: "2026-12-15T19:39:11Z" }] })
    const r = comprometidosDeIncidente("inc:198.51.100", [atm])
    expect(r.origen).toEqual([])
    expect(r.atacados).toHaveLength(1)
    expect(r.atacados[0].compromiso.activo).toBe("atm")
    expect(r.atacados[0].senal.id_decision).toBe("BCO-0016")
  })

  it("un equipo comprometido por OTRO bloque no sale en este incidente", () => {
    const mw = comp({ activo: "middleware", disparadores: [{ id_decision: "d9", clase: "vp_integridad", origen_ip: null }] })
    const api = comp({ activo: "api-movil", disparadores: [{ id_decision: "d7", clase: "vp_acceso_consumado", origen_ip: "203.0.113.5" }] })
    const r = comprometidosDeIncidente("inc:198.51.100", [mw, api])
    expect(r.atacados).toEqual([])
    expect(r.origen).toEqual([])
  })

  it("si el bloque es el de un equipo interno comprometido, sale como origen (ataque lateral)", () => {
    const atm = comp({ activo: "atm", ip: "10.210.0.10",
      disparadores: [{ id_decision: "BCO-0016", clase: "vp_acceso_consumado", origen_ip: "198.51.100.10" }] })
    const wb = comp({ activo: "web-banking", ip: "10.10.0.10",
      disparadores: [{ id_decision: "BCO-0018", clase: "vp_intento_acceso", tipo_disparador: "lateral", origen_ip: "10.210.0.10" }] })
    const r = comprometidosDeIncidente("inc:10.210.0", [atm, wb])
    expect(r.origen.map((c) => c.activo)).toEqual(["atm"])
    expect(r.atacados.map((a) => a.compromiso.activo)).toEqual(["web-banking"])
  })

  it("un equipo ya normal (cerrado) no sale; uno en vigilancia sí", () => {
    const cerrado = comp({ activo: "core-db", estado: "normal", disparadores: [{ id_decision: "a", origen_ip: "198.51.100.3" }] })
    const vig = comp({ activo: "hsm", estado: "vigilancia", disparadores: [{ id_decision: "b", origen_ip: "198.51.100.4" }] })
    const r = comprometidosDeIncidente("inc:198.51.100", [cerrado, vig])
    expect(r.atacados.map((a) => a.compromiso.activo)).toEqual(["hsm"])
  })

  it("con varias señales del bloque toma la más reciente, y un origen no se repite como atacado", () => {
    const eq = comp({ activo: "taquilla", ip: "10.200.0.10", disparadores: [
      { id_decision: "v1", origen_ip: "10.200.0.77", ts: "2026-12-15T10:00:00Z" },
      { id_decision: "v2", origen_ip: "10.200.0.78", ts: "2026-12-15T12:00:00Z" }] })
    const r = comprometidosDeIncidente("inc:10.200.0", [eq])
    expect(r.origen.map((c) => c.activo)).toEqual(["taquilla"])
    expect(r.atacados).toEqual([])
    const otro = comp({ activo: "atm", disparadores: [
      { id_decision: "v1", origen_ip: "10.200.0.77", ts: "2026-12-15T10:00:00Z" },
      { id_decision: "v2", origen_ip: "10.200.0.78", ts: "2026-12-15T12:00:00Z" }] })
    expect(comprometidosDeIncidente("inc:10.200.0", [otro]).atacados[0].senal.id_decision).toBe("v2")
  })

  it("con las IPs que atacaron en el incidente, un equipo del mismo /24 que no atacó no es el origen", () => {
    const auditor = comp({ activo: "auditor", ip: "10.100.0.20", disparadores: [{ id_decision: "z", origen_ip: "198.51.100.9" }] })
    expect(comprometidosDeIncidente("inc:10.100.0", [auditor], new Set(["10.100.0.10"])).origen).toEqual([])
    expect(comprometidosDeIncidente("inc:10.100.0", [auditor], new Set(["10.100.0.20"])).origen.map((c) => c.activo)).toEqual(["auditor"])
  })

  it("sin datos (lista vacía o no es lista) no hay nada", () => {
    expect(comprometidosDeIncidente("inc:198.51.100", [])).toEqual({ origen: [], atacados: [] })
    expect(comprometidosDeIncidente("inc:198.51.100", undefined)).toEqual({ origen: [], atacados: [] })
  })
})
