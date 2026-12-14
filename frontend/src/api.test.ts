import { describe, it, expect, vi, afterEach } from "vitest"
import { getConsola, revertirTodo, revertirUna, SaludSchema, PendienteSchema, DecisionSchema, DetalleSchema, controlesDePendiente, parsearPendiente, baseApi, aprobar, getTrazaDetalle, RedSchema, getSalud, getTrazas, getCaso, getPendientes, ahoraServidor, recordando, listaConocida, PoliticaEstadoSchema, getPolitica, actualizarPolitica } from "./api"

describe("DecisionSchema", () => {
  it("acepta tipo/alertas_suprimidas nulos (una decisión normal los trae null)", () => {
    const d = DecisionSchema.parse({ id_decision: "s1", clase: "vp_intento_acceso", tipo: null, alertas_suprimidas: null })
    expect(d.tipo).toBeNull()
  })
  it("conserva los campos de un compromiso_activo (zod descarta lo que no declara)", () => {
    const d = DecisionSchema.parse({ tipo: "compromiso_activo", activo: "web-banking", evento: "marcar",
      estado_anterior: "normal", estado_nuevo: "posiblemente_comprometido", criterio: null, id_decision_origen: "D-1" })
    expect(d.estado_nuevo).toBe("posiblemente_comprometido")
    expect(d.estado_anterior).toBe("normal")
    expect(d.evento).toBe("marcar")
    expect(d.id_decision_origen).toBe("D-1")
  })
  it("acepta un resumen de actividad suprimida", () => {
    const d = DecisionSchema.parse({ tipo: "actividad_suprimida", alertas_suprimidas: 3 })
    expect(d.alertas_suprimidas).toBe(3)
  })
  it("conserva confianza, MITRE, justificador y RAG del resumen enriquecido", () => {
    const d = DecisionSchema.parse({
      id_decision: "s1", confianza: 1.0, version_justificador: "plantilla-0",
      tecnica_mitre: ["T1110.001"], con_rag: false, motivo: "bloquea a 1.2.3.4",
    })
    expect(d.confianza).toBe(1.0)
    expect(d.tecnica_mitre).toEqual(["T1110.001"])
    expect(d.version_justificador).toBe("plantilla-0")
    expect(d.con_rag).toBe(false)
  })
  it("acepta recomendacion (objeto) y recomendacion null", () => {
    const d = DecisionSchema.parse({
      id_decision: "s1", clase: "vp_intento_acceso",
      recomendacion: { respuesta: "endurecer_servicio", accion_sugerida: "CERRAR_SERVICIO", servicio: "rdp", nota: "RDP expuesto", ruta: null },
    })
    expect(d.recomendacion?.respuesta).toBe("endurecer_servicio")
    expect(DecisionSchema.parse({ recomendacion: null }).recomendacion).toBeNull()
  })
})

describe("DetalleSchema", () => {
  it("parsea el detalle completo (justificación, MITRE, pasajes RAG) y tolera campos extra", () => {
    const d = DetalleSchema.parse({
      id_decision: "s1", justificacion: "Alerta 5760 …", version_justificador: "plantilla-0",
      consulta_rag: "tecnica MITRE T1110", pasajes_usados: ["mitre-T1110"],
      pasajes: [{ id: "mitre-T1110", titulo: "T1110 Brute Force", texto: "fuerza bruta SSH" }],
      justificacion_estructurada: { evidencia: { regla: "5760" }, tecnica_mitre: ["T1110.001"] },
      impacto_determinado: { nivel: "localizado", motivo: "bloquea a 1.2.3.4" },
      campo_no_modelado: 123,
    })
    expect(d.justificacion).toContain("5760")
    expect(d.pasajes_usados?.[0]).toBe("mitre-T1110")
    expect(d.pasajes?.[0].titulo).toBe("T1110 Brute Force")
    expect(d.justificacion_estructurada?.tecnica_mitre).toEqual(["T1110.001"])
    expect(d.impacto_determinado?.motivo).toBe("bloquea a 1.2.3.4")
  })
  it("parsea la recomendacion del detalle", () => {
    const d = DetalleSchema.parse({
      id_decision: "s1",
      recomendacion: { respuesta: "enrutar", ruta: "appsec", servicio: "http", nota: "capa web" },
    })
    expect(d.recomendacion?.respuesta).toBe("enrutar")
    expect(d.recomendacion?.ruta).toBe("appsec")
  })
})

describe("parsearPendiente", () => {
  const veredicto = {
    id: "1", tipo: "menu", prompt: "Elige [1-3]: ",
    lineas: [
      "⚠ Incidente: 10 alerta(s) · 10.40.0.10 -> core-db (ssh) · reglas [5760x9]",
      "── Validación humana requerida ──\nActivo: core-db  ·  Origen: 10.40.0.10  ·  Servicio: ssh\n" +
        "Clase: vp_intento_acceso  ·  Prioridad: 4  ·  Confianza: 1.0\n" +
        "Consecuencia: bloquea a middleware · en cascada: api-movil, middleware, web-banking\n" +
        "Acción final: BLOQUEAR_IP",
      "¿Qué hacer con este incidente?\n  1) aprobar       — ejecuta la acción propuesta\n" +
        "  2) rechazar      — retiene sin ejecutar\n  3) reclasificar  — corrige la clase",
    ],
  }
  it("separa info, consecuencia y las tres opciones (incluye reclasificar)", () => {
    const v = parsearPendiente(veredicto)
    expect(v.incidente).toContain("core-db")
    expect(v.consecuencia).toContain("en cascada")
    expect(v.opciones.map((o) => o.n)).toEqual(["1", "2", "3"])
    expect(v.opciones[2].etiqueta).toContain("reclasificar")
    expect(v.info.join(" ")).not.toContain("¿Qué hacer")   // el título no va en la info
    expect(v.info.join(" ")).not.toContain("Elige [")       // el prompt tampoco
  })
  it("en el submenú de reclasificar deja SOLO las clases, no el menú de veredicto anterior", () => {
    const submenu = {
      id: "2", tipo: "menu", prompt: "Elige [1-5]: ",
      lineas: [veredicto.lineas[2], "Nueva clase:\n  1) vp_acceso_consumado\n  2) fp_actividad_legitima"],
    }
    const v = parsearPendiente(submenu)
    expect(v.opciones.map((o) => o.etiqueta)).toEqual(["vp_acceso_consumado", "fp_actividad_legitima"])
  })
  it("extrae los activos que caerían en cascada al aprobar", () => {
    expect(parsearPendiente(veredicto).cascada).toEqual(["api-movil", "middleware", "web-banking"])
  })
  it("la cascada termina donde empieza el siguiente dato de la consecuencia", () => {
    // Tarjeta de escalada: tras la cascada viene el alcance del cortafuegos, que no son activos que caen.
    const esc = { ...veredicto, lineas: ["Consecuencia: bloquea a middleware · en cascada: api-movil, middleware, web-banking · en fw-core: corta su tráfico hacia todo lo que enruta (api-movil, atm, web-banking)"] }
    expect(parsearPendiente(esc).cascada).toEqual(["api-movil", "middleware", "web-banking"])
  })
  it("la pregunta del agente dice qué se aprueba y dónde", () => {
    // Modo --agente: el agente pregunta por paso («── Validación humana ── ACCION en DISPOSITIVO …»).
    const p = { ...veredicto, prompt: "¿aprobar la ejecución? [s/N] ",
      lineas: ["⚠ Incidente: 10 alerta(s) · 10.200.0.11 -> web-banking (ssh)",
               "── Validación humana ── BLOQUEAR_IP en web-banking (10.10.0.10) contra 10.200.0.11",
               "Consecuencia: bloquea a taquilla (activo interno)"] }
    const v = parsearPendiente(p)
    expect(v.info).toContain("Acción: BLOQUEAR_IP en web-banking (10.10.0.10) contra 10.200.0.11")
    expect(v.consecuencia).toBe("bloquea a taquilla (activo interno)")
  })
  it("sin cascada en la consecuencia, la lista va vacía", () => {
    const sin = { ...veredicto, lineas: ["Consecuencia: bloquea a 10.40.0.10 · 0 servicios detenidos"] }
    expect(parsearPendiente(sin).cascada).toEqual([])
  })
})

describe("baseApi", () => {
  it("relativa en producción, 8787 en dev, override con VITE_API", () => {
    expect(baseApi({ DEV: false })).toBe("")
    expect(baseApi({ DEV: true })).toBe("http://127.0.0.1:8787")
    expect(baseApi({ VITE_API: "http://x", DEV: true })).toBe("http://x")
  })
})

describe("esquemas Zod", () => {
  it("acepta una salud válida", () => {
    const ok = SaludSchema.parse({ t: "x", servicios: [{ nombre: "a", estado: "ok", depende_de: [] }], caidos: 0, total: 1 })
    expect("total" in ok && ok.total).toBe(1)
  })
  it("acepta salud sin datos", () => {
    expect(SaludSchema.parse({ sin_datos: true })).toEqual({ sin_datos: true })
  })
  it("rechaza una salud malformada", () => {
    expect(() => SaludSchema.parse({ servicios: "no-es-lista" })).toThrow()
  })
  it("acepta una pendiente válida", () => {
    expect(PendienteSchema.parse({ id: "1", tipo: "menu", prompt: "x", lineas: [] }).id).toBe("1")
  })
})

describe("controlesDePendiente", () => {
  it("escalada ofrece aprobar='s' y rechazar=''", () => {
    const c = controlesDePendiente({ id: "1", tipo: "escalada", prompt: "[s/N]", lineas: [] })
    expect(c.map((x) => x.respuesta)).toEqual(["s", ""])
  })
  it("menú ofrece 1 y 2", () => {
    const c = controlesDePendiente({ id: "1", tipo: "menu", prompt: "Elige", lineas: [] })
    expect(c.map((x) => x.respuesta)).toEqual(["1", "2"])
  })
})

describe("aprobar", () => {
  afterEach(() => vi.unstubAllGlobals())
  const cuerpoDe = (f: ReturnType<typeof vi.fn>) => JSON.parse(f.mock.calls[0][1].body)

  it("envía el paso del menú que vio el analista", async () => {
    const f = vi.fn().mockResolvedValue({ ok: true })
    vi.stubGlobal("fetch", f)
    expect(await aprobar("7", "1", 2)).toBe("ok")
    expect(cuerpoDe(f)).toEqual({ id: "7", respuesta: "1", paso: 2 })
  })

  it("sin paso no lo manda (escaladas de la ruta bloqueante)", async () => {
    const f = vi.fn().mockResolvedValue({ ok: true })
    vi.stubGlobal("fetch", f)
    await aprobar("7", "s")
    expect(cuerpoDe(f)).toEqual({ id: "7", respuesta: "s" })
  })

  it("409 o error de red -> fallo; 401 -> auth (el analista ve que es el token)", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue({ ok: false, status: 409 }))
    expect(await aprobar("7", "1", 0)).toBe("fallo")
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new Error("red")))
    expect(await aprobar("7", "1", 0)).toBe("fallo")
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue({ ok: false, status: 401 }))
    expect(await aprobar("7", "1", 0)).toBe("auth")
  })
})

describe("PendienteSchema.paso", () => {
  it("conserva el paso que manda la cola", () => {
    expect(PendienteSchema.parse({ id: "1", tipo: "menu", prompt: "x", lineas: [], paso: 1 }).paso).toBe(1)
  })
})

describe("getTrazaDetalle", () => {
  afterEach(() => vi.unstubAllGlobals())
  it("pide el detalle del registro concreto cuando conoce su índice", async () => {
    const f = vi.fn().mockResolvedValue({ ok: true, json: async () => ({ id_decision: "s1" }) })
    vi.stubGlobal("fetch", f)
    await getTrazaDetalle("s1", 4)
    expect(f.mock.calls[0][0]).toMatch(/\/api\/traza\/s1\?indice=4$/)
    await getTrazaDetalle("s1")
    expect(f.mock.calls[1][0]).toMatch(/\/api\/traza\/s1$/)
  })
})

// A2 de la auditoría: un token rechazado, el daemon caído y una respuesta que no valida son fallos
// DISTINTOS — el visor los separa para no decir «daemon caído» cuando el problema es el token.
describe("clasificación de fallos", () => {
  afterEach(() => vi.unstubAllGlobals())
  it("401 -> causa auth", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue({ ok: false, status: 401 }))
    const r = await getSalud()
    expect(r).toMatchObject({ causa: "auth" })
  })
  it("fetch que revienta -> causa red", async () => {
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new TypeError("fetch failed")))
    expect(await getSalud()).toMatchObject({ causa: "red" })
  })
  it("respuesta que no valida -> causa datos (no «daemon caído»)", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue({ ok: true, json: async () => ({ otra_cosa: 1 }) }))
    expect(await getSalud()).toMatchObject({ causa: "datos" })
  })
})

describe("listas tolerantes", () => {
  afterEach(() => vi.unstubAllGlobals())
  it("un registro malformado se descarta sin tirar la lista entera", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue({
      ok: true,
      json: async () => [{ id_decision: "a" }, { tecnica_mitre: 5 }, { id_decision: "b" }],
    }))
    const r = await getTrazas()
    expect(Array.isArray(r)).toBe(true)
    expect((r as { id_decision?: string }[]).map((d) => d.id_decision)).toEqual(["a", "b"])
  })
  it("si NINGÚN registro valida, es un fallo de datos", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue({ ok: true, json: async () => [{ tecnica_mitre: 5 }] }))
    expect(await getTrazas()).toMatchObject({ causa: "datos" })
  })
})

describe("getCaso (ciclo de caso plegado en el servidor)", () => {
  afterEach(() => vi.unstubAllGlobals())
  it("pide /api/caso/<id>: el pliegue va sobre el fichero completo, el caso no «rejuvenece»", async () => {
    const f = vi.fn().mockResolvedValue({
      ok: true,
      json: async () => ({ estado: "en_revision", asignado: "ana", notas: [{ texto: "visto" }] }),
    })
    vi.stubGlobal("fetch", f)
    const r = await getCaso("s1")
    expect(f.mock.calls[0][0]).toMatch(/\/api\/caso\/s1$/)
    expect(r).toMatchObject({ estado: "en_revision", asignado: "ana" })
  })
})

describe("listaConocida", () => {
  it("devuelve la lista buena, los datos congelados de un fallo, o null", () => {
    expect(listaConocida([1, 2])).toEqual([1, 2])
    expect(listaConocida({ error: "x", datos: [3] })).toEqual([3])
    expect(listaConocida({ error: "x" })).toBeNull()
    expect(listaConocida(undefined)).toBeNull()
  })
})

describe("reloj del servidor (SLA sin drift)", () => {
  afterEach(() => vi.unstubAllGlobals())
  it("ancla «ahora» a la cabecera Date del daemon, no al reloj del navegador", async () => {
    const servidor = Date.now() + 90_000                 // navegador 90 s atrasado respecto al daemon
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue({
      ok: true, json: async () => [],
      headers: { get: (k: string) => (k.toLowerCase() === "date" ? new Date(servidor).toUTCString() : null) },
    }))
    await getPendientes()
    expect(Math.abs(ahoraServidor() - servidor)).toBeLessThan(2000)
  })
  it("un jitter pequeño (latencia de una respuesta) no mueve el ancla a cada sondeo", async () => {
    const base = Date.now() + 60_000
    const conFecha = (t: number) => ({
      ok: true, json: async () => [],
      headers: { get: (k: string) => (k.toLowerCase() === "date" ? new Date(t).toUTCString() : null) },
    })
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(conFecha(base)))
    await getPendientes()
    const antes = ahoraServidor() - Date.now()
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(conFecha(base + 800)))   // +0,8 s de latencia
    await getPendientes()
    expect(ahoraServidor() - Date.now()).toBe(antes)       // < 2 s de diferencia: se conserva el ancla
  })
})

describe("recordando (el fallo conserva los últimos datos buenos)", () => {
  it("adjunta datos y desde al fallo; los datos buenos pasan tal cual", () => {
    expect(recordando({ error: "x", causa: "red" }, { v: [1], en: 123 }))
      .toEqual({ error: "x", causa: "red", datos: [1], desde: 123 })
    expect(recordando({ error: "x" }, undefined)).toEqual({ error: "x" })
    expect(recordando([2], { v: [1], en: 123 })).toEqual([2])
  })
})

describe("RedSchema", () => {
  it("valida la respuesta de /api/red", () => {
    const r = RedSchema.parse({
      nodos: [{ nombre: "web-banking", ip: "10.10.0.10", tipo: "servidor", zona: "DMZ", funcion: null, criticidad: "alta",
        servicios_prestados: [443], depende_de: ["middleware"], salud: null,
        actividad: { objetivo: 2, origen: 0, contuvo_aqui: 1, pendientes: 0, estado: "contenido", ultima: "2026-09-30T10:00:00Z" } }],
      enlaces: [["web-banking", "fw-core"]], dependencias: [], zonas: [{ nombre: "DMZ", nodos: ["web-banking"] }], avisos: [],
    })
    expect(r.nodos[0].actividad.estado).toBe("contenido")
  })
  it("DecisionSchema conserva relaciones y contención", () => {
    const d = DecisionSchema.parse({ id_decision: "s1", relaciones: { "web-banking": ["objetivo"] }, contencion: "contenida", dispositivo: "fw-core" })
    expect(d.relaciones).toEqual({ "web-banking": ["objetivo"] })
    expect(d.dispositivo).toBe("fw-core")
  })
})

describe("revertirTodo", () => {
  afterEach(() => vi.unstubAllGlobals())
  it("manda el gesto explícito (confirmar) que exige el backend", async () => {
    const f = vi.fn().mockResolvedValue({ ok: true, json: async () => ({ revertidas: 1, fallidas: 0 }) })
    vi.stubGlobal("fetch", f)
    await revertirTodo()
    expect(JSON.parse(f.mock.calls[0][1].body)).toMatchObject({ confirmar: true })
  })
})

describe("revertirUna", () => {
  afterEach(() => vi.unstubAllGlobals())
  it("manda el índice y el gesto explícito al endpoint individual", async () => {
    const f = vi.fn().mockResolvedValue({ ok: true, json: async () => ({ revertida: true }) })
    vi.stubGlobal("fetch", f)
    await revertirUna(9)
    expect(f.mock.calls[0][0]).toMatch(/\/api\/revertir$/)
    expect(JSON.parse(f.mock.calls[0][1].body)).toMatchObject({ indice: 9, confirmar: true })
  })
})

describe("getConsola", () => {
  afterEach(() => vi.unstubAllGlobals())
  it("pide el feed incremental con ?desde y parsea las líneas", async () => {
    const f = vi.fn().mockResolvedValue({
      ok: true,
      json: async () => ({ hasta: 7, lineas: [{ n: 7, t: "16:02:11", linea: "⚠ Incidente: x" }] }),
    })
    vi.stubGlobal("fetch", f)
    const r = await getConsola(5)
    expect(f.mock.calls[0][0]).toMatch(/\/api\/consola\?desde=5$/)
    expect(r).toMatchObject({ hasta: 7 })
  })
})

describe("política (objeto)", () => {
  afterEach(() => vi.unstubAllGlobals())
  const muestra = {
    familias: [{
      familia: "fuerza_bruta", clase_tipica: "vp_intento_acceso", accion: "BLOQUEAR_IP", impacto: "localizado",
      automatizacion: "automatica_si_confianza", mitre: ["T1110"], nivel: null, ruta: null, vetos: [],
      recomendacion: null, postura_familia: null, automatizacion_efectiva: "automatica_si_confianza",
    }],
    zonas: [{
      zona: "dmz", automatizacion: "humano_siempre", protegida: false,
      dispositivos: [{ activo: "srv1", criticidad: "alta", override: null, postura_efectiva: "humano_siempre",
        cascada: ["srv2"], radio: 1, cascada_posiblemente_incompleta: false }],
    }],
  }
  it("el schema acepta el objeto {familias, zonas} y conserva los campos nuevos", () => {
    const p = PoliticaEstadoSchema.parse(muestra)
    expect(p.familias[0].automatizacion_efectiva).toBe("automatica_si_confianza")
    expect(p.zonas[0].dispositivos[0].radio).toBe(1)
  })
  it("getPolitica pide el objeto", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue({ ok: true, json: async () => muestra }))
    const r = await getPolitica()
    expect("error" in r).toBe(false)
  })
  it("actualizarPolitica hace POST con el cuerpo y el token", async () => {
    const f = vi.fn().mockResolvedValue({ ok: true })
    vi.stubGlobal("fetch", f)
    await actualizarPolitica({ dimension: "zona", clave: "dmz", automatizacion: null }, "tok")
    expect(f.mock.calls[0][0]).toMatch(/\/api\/politica$/)
    expect(f.mock.calls[0][1].method).toBe("POST")
    expect(JSON.parse(f.mock.calls[0][1].body)).toEqual({ dimension: "zona", clave: "dmz", automatizacion: null })
    expect(f.mock.calls[0][1].headers.Authorization).toBe("Bearer tok")
  })
  it("actualizarPolitica rechaza si el servidor responde error", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue({ ok: false, status: 400 }))
    await expect(actualizarPolitica({ dimension: "familia", clave: "x", automatizacion: "humano_siempre" })).rejects.toThrow()
  })
})

describe("sesión de la consola", () => {
  it("comprobarSesion distingue abierta, identificado, rechazado, bloqueo y daemon antiguo", async () => {
    const { comprobarSesion } = await import("./api")
    const resp = (status: number, body: unknown = {}, cab: Record<string, string> = {}) =>
      ({ status, ok: status < 400, headers: new Headers(cab), json: async () => body }) as Response
    const f = vi.spyOn(globalThis, "fetch")
    f.mockResolvedValueOnce(resp(200, { requiere_token: false, operador: null }))
    expect(await comprobarSesion("")).toEqual({ tipo: "ok", requiereToken: false, operador: null, rol: null, gestionOperadores: false })
    f.mockResolvedValueOnce(resp(200, { requiere_token: true, operador: "ana", rol: "admin", gestion_operadores: true }))
    expect(await comprobarSesion("t")).toEqual({ tipo: "ok", requiereToken: true, operador: "ana", rol: "admin", gestionOperadores: true })
    expect(f.mock.calls[1][1]).toEqual({ headers: { Authorization: "Bearer t" } })
    f.mockResolvedValueOnce(resp(401))
    expect(await comprobarSesion("t")).toEqual({ tipo: "rechazado" })
    f.mockResolvedValueOnce(resp(429, {}, { "Retry-After": "17" }))
    expect(await comprobarSesion("t")).toEqual({ tipo: "bloqueado", segundos: 17 })
    f.mockResolvedValueOnce(resp(404))
    expect(await comprobarSesion("t")).toEqual({ tipo: "ok", requiereToken: true, operador: null, rol: null, gestionOperadores: false })
    f.mockRejectedValueOnce(new TypeError("fetch failed"))
    expect(await comprobarSesion("t")).toEqual({ tipo: "sin_red" })
    f.mockRestore()
  })

  it("con token por persona firma el nombre del daemon, no el escrito a mano", async () => {
    const { iniciarSesion, cerrarSesion, operadorActual, fijarOperador, operadorVerificado } = await import("./api")
    fijarOperador("escrito")
    iniciarSesion("identificado", "ana")
    expect(operadorActual()).toBe("ana"); expect(operadorVerificado()).toBe(true)
    iniciarSesion("compartido", null)
    expect(operadorActual()).toBe("escrito"); expect(operadorVerificado()).toBe(false)
    cerrarSesion(); fijarOperador("")
  })
})
