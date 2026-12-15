import { describe, it, expect } from "vitest"
import { desenlaceDe, resumenDecisiones, pasaFiltro, pasosDe, FILTROS_DECISION } from "./decisiones"
import type { Decision, Detalle } from "./api"

const d = (x: Partial<Decision>): Decision => ({ id_decision: "s", clase: "vp_intento_acceso", ...x }) as Decision

describe("desenlaceDe: en qué acabó cada decisión", () => {
  it("prioriza lo que conviene revisar", () => {
    expect(desenlaceDe(d({ contencion: "fallida" })).id).toBe("fallida")
    expect(desenlaceDe(d({ veredicto_humano: "reclasificar", clase_reclasificada: "fp_actividad_legitima" })).id).toBe("reclasificada")
    expect(desenlaceDe(d({ veredicto_humano: "rechazar" })).id).toBe("rechazada")
    expect(desenlaceDe(d({ resultado_filtro: "veta", accion_final: null })).id).toBe("vetada")
    expect(desenlaceDe(d({ requiere_humano: true })).id).toBe("pendiente")
    expect(desenlaceDe(d({ contencion: "contenida" }))).toMatchObject({ id: "contenida", tono: "ok", degradada: false })
    expect(desenlaceDe(d({ contencion: "contenida", resultado_filtro: "degrada" })).degradada).toBe(true)
    expect(desenlaceDe(d({ contencion: "enrutada" })).id).toBe("enrutada")
    expect(desenlaceDe(d({ clase: "fp_actividad_legitima" })).id).toBe("falso_positivo")
    expect(desenlaceDe(d({ tipo: "reversion" })).id).toBe("sistema")
  })
})

describe("resumen y filtros", () => {
  const ds = [
    d({ contencion: "contenida" }), d({ contencion: "contenida", requiere_humano: true, veredicto_humano: "aprobar" }),
    d({ requiere_humano: true, veredicto_humano: "rechazar" }), d({ requiere_humano: true, veredicto_humano: "reclasificar" }),
    d({ resultado_filtro: "degrada", contencion: "contenida" }), d({ resultado_filtro: "veta", accion_final: null }),
    d({ contencion: "fallida" }), d({ tipo: "actividad_suprimida" }),
  ]
  it("cuenta solo decisiones y separa lo que pasó con ellas", () => {
    expect(resumenDecisiones(ds)).toEqual({ total: 7, autoContenidas: 2, humano: 3, aprobadas: 1, corregidas: 2,
      rechazadas: 1, reclasificadas: 1, frenadas: 2, degradadas: 1, vetadas: 1, fallidas: 1 })
  })
  it("cada filtro deja lo suyo; «todas» incluye los registros de sistema", () => {
    const n = (id: string) => ds.filter((x) => pasaFiltro(x, id as never)).length
    expect(FILTROS_DECISION[0].id).toBe("todas")
    expect(n("todas")).toBe(8)
    expect(n("frenadas")).toBe(2)
    expect(n("corregidas")).toBe(2)
    expect(n("fallidas")).toBe(1)
    expect(n("contenidas")).toBe(3)
  })
})

describe("la cadena del origen en «Cómo se decidió»", () => {
  const CAD = { regla: "fuerza_bruta→acceso", fase_actual: "acceso", fase_avanzada: true, prioridad_antes: 3,
    fases: [{ fase: "reconocimiento", hora: "2026-11-24T19:18:00Z" }, { fase: "fuerza_bruta", hora: "2026-11-24T19:20:00Z" }] }
  it("el paso «Clasificación» dice que forma parte de una cadena, con sus fases", () => {
    const p = pasosDe(d({ clase: "vp_acceso_consumado", prioridad: 4 }), { cadena: CAD })
    expect(p[1].titulo).toBe("Clasificación")
    expect(p[1].texto).toContain("forma parte de una cadena del mismo origen: reconocimiento → fuerza bruta → acceso consumado")
  })
  it("sin cadena, el paso no cambia", () => {
    expect(pasosDe(d({ clase: "vp_acceso_consumado" }), {})[1].texto).not.toContain("cadena")
  })
})

describe("una decisión revertida cuenta su final", () => {
  const rev = { timestamp: "2026-11-23T14:48:22Z", operador: "ana", motivo: "des-bloqueo individual", indice: 18 }
  it("su desenlace es «revertida», no «contenida»", () => {
    expect(desenlaceDe(d({ contencion: "contenida", reversion: rev }))).toMatchObject({ id: "revertida", texto: "revertida" })
  })
  it("sale en «Revertidas» y ya no en «Contenidas»", () => {
    const x = d({ contencion: "contenida", reversion: rev })
    expect(pasaFiltro(x, "revertidas")).toBe(true)
    expect(pasaFiltro(x, "contenidas")).toBe(false)
    expect(pasaFiltro(d({ contencion: "contenida" }), "revertidas")).toBe(false)
    expect(FILTROS_DECISION.map((f) => f.nombre)).toContain("Revertidas")
  })
  it("la ejecución sigue contando lo que pasó y un 7.º paso cuenta la reversión", () => {
    const p = pasosDe(d({ contencion: "contenida", dispositivo: "core-db", reversion: rev }), null)
    expect(p).toHaveLength(7)
    expect(p[5]).toMatchObject({ titulo: "Ejecución", etiqueta: "contenida" })
    expect(p[6]).toMatchObject({ titulo: "Reversión", estado: "violeta", etiqueta: "revertida" })
    expect(p[6].texto).toMatch(/^revertida a las .+ por ana \(des-bloqueo individual\)$/)
  })
  it("una contención PERDIDA (la regla desapareció del equipo) se cuenta como tal, no como reversión de alguien", () => {
    const perdida = { timestamp: "2026-11-23T18:20:00Z", motivo: "contención perdida: BLOQUEAR_IP 198.51.100.14 ya no está en atm",
      indice: 30, perdida: true }
    const x = d({ contencion: "contenida", reversion: perdida })
    expect(desenlaceDe(x)).toMatchObject({ id: "revertida", texto: "perdida", tono: "aviso" })
    expect(pasaFiltro(x, "revertidas")).toBe(true)
    const p = pasosDe(x, null)
    expect(p[6]).toMatchObject({ titulo: "Reversión", etiqueta: "perdida", estado: "aviso" })
    expect(p[6].texto).toMatch(/^la regla ya no estaba en el equipo: lo comprobó el MDR a las .+ al repetirse el ataque, y lo decidió de nuevo$/)
  })
  it("sin reversión, seis pasos", () => {
    expect(pasosDe(d({ contencion: "contenida" }), null)).toHaveLength(6)
  })
})

describe("pasosDe: el recorrido de la decisión en seis pasos", () => {
  it("con el detalle: alerta, clasificación, propuesta, política, analista y ejecución", () => {
    const det = {
      justificacion_estructurada: { evidencia: { origen_ip: "203.0.113.7", activo: "web-banking", regla: 100100 }, tecnica_mitre: ["T1110"] },
      accion_propuesta: "AISLAR_NODO", accion_final: "BLOQUEAR_IP", resultado_filtro: "degrada",
      impacto_determinado: { nivel: "localizado", motivo: "bloquea a 203.0.113.7", activos_afectados_en_cascada: [] },
      orden: { accion_id: "BLOQUEAR_IP", nodo_objetivo: "fw-core" }, ejecucion: { exito: true }, verificacion: { verificado: true },
    } as unknown as Detalle
    const p = pasosDe(d({ confianza: 0.97, prioridad: 4, origen_ip: "203.0.113.7", activo: "web-banking" }), det)
    expect(p.map((x) => x.titulo)).toEqual(["Alerta del SIEM", "Clasificación", "Propuesta del motor", "Política del cliente", "Analista", "Ejecución"])
    expect(p[0].texto).toMatch(/203\.0\.113\.7 contra web-banking/)
    expect(p[1]).toMatchObject({ estado: "ok", etiqueta: "confianza 0.97" })
    expect(p[2].texto).toMatch(/AISLAR_NODO/)
    expect(p[3]).toMatchObject({ estado: "aviso", etiqueta: "degrada" })
    expect(p[4]).toMatchObject({ estado: "neutro", etiqueta: "no hizo falta" })
    expect(p[5]).toMatchObject({ estado: "ok", etiqueta: "contenida" })
  })
  it("el aviso de equipo comprometido sale en el paso «Clasificación» (D1: se contiene sin pasar por Aprobaciones)", () => {
    const aviso = "El activo web-banking ya figura como posiblemente comprometido desde 09:10 — valorar AISLAR_NODO"
    const con = pasosDe(d({ clase: "vp_intento_acceso", prioridad: 4 }), { compromiso_contexto: { texto: aviso } } as unknown as Detalle)
    expect(con[1].texto).toContain(aviso)
    const sin = pasosDe(d({ clase: "vp_intento_acceso", prioridad: 4 }), {} as unknown as Detalle)
    expect(sin[1].texto).not.toContain("comprometido")
    expect(con[1].texto).toBe(`${sin[1].texto} · ${aviso}`)
  })
  it("veto, corrección del analista, cascada y fallo se marcan", () => {
    const det = { resultado_filtro: "veta", accion_propuesta: "BLOQUEAR_IP", accion_final: null, orden: null,
      impacto_determinado: { activos_afectados_en_cascada: ["api-movil"] } } as unknown as Detalle
    const p = pasosDe(d({ requiere_humano: true, veredicto_humano: "reclasificar", veredicto_por: "ana", clase_reclasificada: "fp_actividad_legitima" }), det)
    expect(p[1].estado).toBe("aviso")                    // el analista corrigió la clase
    expect(p[2]).toMatchObject({ estado: "aviso" })       // cascada
    expect(p[3]).toMatchObject({ estado: "critico", etiqueta: "veta" })
    expect(p[4]).toMatchObject({ estado: "humano", etiqueta: "reclasificó ana" })
    const sinNombre = pasosDe(d({ requiere_humano: true, veredicto_humano: "aprobar", decidido_en: "2026-11-04T18:55:14Z", espera_humana_s: 24.4 }), null)
    expect(sinNombre[4].etiqueta).toBe("aprobó · sin nombre registrado")
    expect(sinNombre[4].texto).toMatch(/^aprobó la propuesta · \d{2}:\d{2}:\d{2} · 24 s después de llegar a la cola$/)
    expect(p[5].estado).toBe("neutro")
  })
  it("sin el detalle aún, usa lo que trae la lista", () => {
    const p = pasosDe(d({ contencion: "fallida", accion_final: "MATAR_CONEXION" }), null)
    expect(p[5]).toMatchObject({ estado: "critico", etiqueta: "fallida" })
  })
})

describe("«Decididas por mí»", () => {
  it("solo las que firmó el operador de la sesión con su veredicto", () => {
    const mia = d({ veredicto_humano: "aprobar", veredicto_por: "ana" })
    const otra = d({ veredicto_humano: "aprobar", veredicto_por: "leo" })
    const auto = d({})
    expect([mia, otra, auto].filter((x) => pasaFiltro(x, "decididas_por_mi", "ana"))).toEqual([mia])
    expect(pasaFiltro(mia, "decididas_por_mi", "")).toBe(false)
    expect(FILTROS_DECISION.some((f) => f.id === "decididas_por_mi")).toBe(true)
  })
})

describe("pasosDe: respuesta lateral", () => {
  const lateral = { origen: "taquilla", origen_ip: "10.200.0.10", atacado: "web-banking", accion_original: "BLOQUEAR_IP", aislable: true }
  const frase = (x: Partial<Decision>) => pasosDe(d(x), null).map((p) => p.texto).join(" | ")
  it("cuenta qué propuso el motor y qué eligió el analista", () => {
    expect(frase({ lateral, accion_elegida: "BLOQUEAR_IP", accion_final: "AISLAR_NODO" }))
      .toContain("propuso aislar el origen interno taquilla; el analista eligió bloquear su IP")
  })
  it("si aprobó el aislamiento lo dice, y sin lateral no hay frase", () => {
    expect(frase({ lateral, accion_elegida: "AISLAR_NODO" })).toContain("el analista eligió aislarlo")
    expect(frase({ accion_final: "BLOQUEAR_IP" })).not.toContain("origen interno")
  })
  it("si el origen no se pudo aislar no dice que el motor lo propusiera ni que el analista eligiera", () => {
    const noAislable = { ...lateral, aislable: false, motivo_no_aislable: "el perfil no declara una IP de gestión" }
    const f = frase({ lateral: noAislable, accion_elegida: "BLOQUEAR_IP", accion_final: "BLOQUEAR_IP", accion_propuesta: "BLOQUEAR_IP" })
    expect(f).toContain("BLOQUEAR_IP · el origen es el equipo interno taquilla; no se pudo aislar: el perfil no declara una IP de gestión")
    expect(f).not.toContain("propuso aislar")
    expect(f).not.toContain("el analista eligió")
  })
  it("la frase va tras la propuesta con « · »", () => {
    expect(frase({ lateral, accion_propuesta: "AISLAR_NODO" })).toContain("AISLAR_NODO · propuso aislar el origen interno taquilla")
  })
})
