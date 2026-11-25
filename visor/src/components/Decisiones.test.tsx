import { describe, it, expect, vi, beforeEach } from "vitest"
import { render, screen, fireEvent, within } from "@testing-library/react"
import type { Decision } from "@/api"

// El detalle se pide a /api/traza/<id>: aquí lo sirve un doble.
const h = vi.hoisted(() => ({ detalle: {} as unknown, decisiones: [] as unknown[], watch: [] as unknown[], pedidos: [] as unknown[][] }))
vi.mock("@/api", async (orig) => {
  const real = await orig<typeof import("@/api")>()
  return {
    ...real,
    getTrazaDetalle: async (...a: unknown[]) => { h.pedidos.push(a); return h.detalle },
    useSondeo: (fn: unknown) => (fn === real.getWatchlist ? h.watch : h.decisiones),
  }
})
import { InspectorDecision, Decisiones } from "./Decisiones"

// El detalle de una decisión vive en el inspector (antes, en la fila desplegada).
const fila = (d: Decision) => render(<InspectorDecision d={d} />)
const boton = (activo: string) => screen.getByRole("button", { name: new RegExp(`ver detalle de ${activo}`, "i") })

describe("Detalle de una decisión", () => {
  it("muestra dónde quedó contenida y desde dónde escaló", async () => {
    h.detalle = {
      id_decision: "s1", justificacion: "fuerza bruta",
      orden: { accion_id: "BLOQUEAR_IP", nodo_objetivo: "objetivo-vuln" },
      ejecucion: { exito: false }, verificacion: { verificado: false },
      escalada: { resultado: "mitigado", escalado: true, dispositivo_ejecutor: "gateway" },
    }
    fila({ id_decision: "s1", clase: "vp_intento_acceso" })
    expect(await screen.findByText(/Contenida en gateway · escaló desde objetivo-vuln/)).toBeInTheDocument()
  })

  it("tras escalar muestra la orden efectiva y el intento fallido por separado", async () => {
    h.detalle = {
      id_decision: "s5", accion_propuesta: "BLOQUEAR_IP", accion_final: "BLOQUEAR_IP", resultado_filtro: "permite",
      orden: { accion_id: "BLOQUEAR_IP", nodo_objetivo: "web-banking" },
      ejecucion: { exito: false, comando_ejecutado: "iptables -A INPUT -s 198.51.100.10 -j DROP" },
      verificacion: { verificado: false }, veredicto_escalada: "aprobar",
      escalada: { resultado: "mitigado", escalado: true, dispositivo_ejecutor: "fw-core",
        orden_efectiva: { accion_id: "BLOQUEAR_IP_FIREWALL", nodo_objetivo: "fw-core" } },
    }
    fila({ id_decision: "s5", clase: "vp_intento_acceso" })
    expect(await screen.findByText(/Contenida en fw-core/)).toBeInTheDocument()
    expect(screen.getByText("BLOQUEAR_IP_FIREWALL")).toBeInTheDocument()
    expect(screen.getByText(/intento en web-banking: no respondió/)).toBeInTheDocument()
    expect(screen.queryByText("iptables -A INPUT -s 198.51.100.10 -j DROP")).not.toBeInTheDocument()
    expect(screen.getByText("escalada aprobada por el analista")).toBeInTheDocument()
  })

  it("tras escalar, el impacto es el del dispositivo que contuvo, no el del activo", async () => {
    h.detalle = {
      id_decision: "s7",
      impacto_determinado: { motivo: "bloquea a 198.51.100.10 (origen no inventariado) · 0 servicios detenidos" },
      orden: { accion_id: "BLOQUEAR_IP", nodo_objetivo: "web-banking" },
      ejecucion: { exito: false }, verificacion: { verificado: false },
      escalada: { resultado: "mitigado", escalado: true, dispositivo_ejecutor: "fw-core",
        impacto_efectivo: { dispositivo: "fw-core",
          motivo: "bloquea a 198.51.100.10 · en fw-core: corta su tráfico hacia todo lo que enruta (api-movil, atm, web-banking)" } },
    }
    fila({ id_decision: "s7", clase: "vp_intento_acceso" })
    expect(await screen.findByText(/corta su tráfico hacia todo lo que enruta/)).toBeInTheDocument()
    expect(screen.queryByText(/0 servicios detenidos/)).not.toBeInTheDocument()
  })

  it("si el modelo respondió y se descartó, el detalle lo dice y enseña lo que respondió", async () => {
    h.detalle = { id_decision: "s8", justificacion: "Alerta 5763 … [justificación de plantilla — baseline, no modelo]",
      justificacion_descartada: { motivo: "no citaba ningún dato de la alerta", texto: "La fuerza bruta en general" } }
    fila({ id_decision: "s8", clase: "vp_intento_acceso" })
    expect(await screen.findByText(/El modelo respondió, pero su texto se descartó: no citaba ningún dato de la alerta/)).toBeInTheDocument()
    expect(screen.getByText(/La fuerza bruta en general/)).toBeInTheDocument()
  })

  it("una amenaza enrutada muestra su destino, no «sin acción»", async () => {
    h.detalle = { id_decision: "s6", ruta: "cola-appsec-banco", accion_final: null, orden: null, resultado_filtro: "sin_accion" }
    fila({ id_decision: "s6", clase: "amenaza_enrutada" })
    expect(await screen.findByText(/Enrutada a cola-appsec-banco/)).toBeInTheDocument()
    expect(screen.queryByText("Sin acción de contención")).not.toBeInTheDocument()
  })

  it("una decisión retenida por el analista dice que no se ejecutó nada", async () => {
    h.detalle = { id_decision: "s2", veredicto_humano: "rechazar", accion_final: "BLOQUEAR_IP", orden: null }
    fila({ id_decision: "s2", clase: "vp_intento_acceso" })
    expect(await screen.findByText(/Retenida por el analista/)).toBeInTheDocument()
  })

  it("muestra la acción propuesta frente a la final y cómo la trató el filtro", async () => {
    h.detalle = { id_decision: "s3", accion_propuesta: "AISLAR_NODO", accion_final: "BLOQUEAR_IP",
      resultado_filtro: "degrada", requiere_humano: false, orden: null }
    fila({ id_decision: "s3", clase: "vp_intento_acceso" })
    expect(await screen.findByText("AISLAR_NODO → BLOQUEAR_IP")).toBeInTheDocument()
    expect(screen.getByText("degradada — se sustituye por BLOQUEAR_IP")).toBeInTheDocument()
  })

  it("si la propuesta pasó tal cual, no pinta flecha", async () => {
    h.detalle = { id_decision: "s4", accion_propuesta: "BLOQUEAR_IP", accion_final: "BLOQUEAR_IP",
      resultado_filtro: "permite", orden: null }
    fila({ id_decision: "s4", clase: "vp_intento_acceso" })
    expect(await screen.findByText("automática")).toBeInTheDocument()
    expect(screen.queryByText(/BLOQUEAR_IP → /)).not.toBeInTheDocument()
  })
})

describe("Detalle de una decisión: cadena del origen", () => {
  const CAD = { regla: "fuerza_bruta→acceso", fase_actual: "acceso", fase_avanzada: true, prioridad_antes: 3,
    fases: [{ fase: "reconocimiento", hora: "2026-11-24T19:18:00Z", id_decision: "d-1", activo: "api-movil", desenlace: "contenida" }] }
  it("con cadena, el bloque Origen lleva la línea «Cadena:» encima de lo que ya pasó", async () => {
    h.detalle = { id_decision: "s9", justificacion: "x", cadena: CAD }
    fila({ id_decision: "s9", clase: "vp_acceso_consumado", origen_ip: "198.51.100.10", activo: "web-banking" })
    const origen = screen.getByRole("region", { name: "Origen" })
    expect(await within(origen).findByText("Cadena:")).toBeInTheDocument()
    expect(within(origen).getByText(/reconocimiento \d\d:\d\d → acceso consumado · fase avanzada/)).toBeInTheDocument()
  })
  it("sin cadena, el bloque Origen no la lleva", async () => {
    h.detalle = { id_decision: "s9", justificacion: "x" }
    fila({ id_decision: "s9", clase: "vp_acceso_consumado", origen_ip: "198.51.100.10", activo: "web-banking" })
    await screen.findByText("x")
    expect(within(screen.getByRole("region", { name: "Origen" })).queryByText("Cadena:")).not.toBeInTheDocument()
  })
})

describe("Lista de decisiones", () => {
  beforeEach(() => { h.detalle = {} })
  const lista = (ds: Decision[], sistema = false) => {
    h.decisiones = ds
    const r = render(<Decisiones />)
    if (sistema) fireEvent.click(screen.getByRole("checkbox", { name: /Incluir registros del sistema/ }))
    return r
  }

  it("muestra la prioridad y el desenlace de una reclasificación", () => {
    lista([{ id_decision: "s1", prioridad: 4, clase: "vp_intento_acceso", requiere_humano: true,
      veredicto_humano: "reclasificar", clase_reclasificada: "fp_actividad_legitima" }])
    expect(screen.getByText("P4 · crítica")).toBeInTheDocument()
    expect(screen.getByText("reclasificada: vp_intento_acceso → fp_actividad_legitima")).toBeInTheDocument()
    expect(screen.getAllByText("reclasificada").length).toBeGreaterThan(0)
  })

  it("marca una acción degradada por el perfil", () => {
    lista([{ id_decision: "s2", activo: "x", resultado_filtro: "degrada", accion_propuesta: "AISLAR_NODO", accion_final: "BLOQUEAR_IP" }])
    expect(within(boton("x")).getByText("BLOQUEAR_IP")).toBeInTheDocument()
    expect(within(boton("x")).getByText("degradada")).toHaveAttribute("title", "propuesta: AISLAR_NODO")
  })

  it("una reversión se pinta como tal: qué decisión deshizo, dónde y si se aplicó", () => {
    lista([{ tipo: "reversion", id_decision_revertida: "s3", exito: true, nodo: "web-banking" },
           { tipo: "reversion", id_decision_revertida: "s4", exito: false, nodo: "fw-core" }], true)
    expect(screen.getByText(/reversión de s3 en web-banking: aplicada/)).toBeInTheDocument()
    expect(screen.getByText(/reversión de s4 en fw-core: falló/)).toBeInTheDocument()
  })

  it("un error al procesar un incidente se pinta como tal", () => {
    lista([{ id_decision: "s5", tipo: "error", activo: "web-banking", origen_ip: "1.1.1.1", error: "OSError: docker" }], true)
    expect(screen.getByText(/error al procesar el incidente de 1.1.1.1 → web-banking: OSError: docker/)).toBeInTheDocument()
  })

  it("la actividad propia del MDR se pinta como tal, no como decisión", () => {
    lista([{ id_decision: "p1", tipo: "actividad_propia", activo: "web-banking" }], true)
    expect(screen.getByText(/actividad propia del MDR en web-banking/)).toBeInTheDocument()
    expect(screen.queryByRole("region", { name: "Decisión" })).not.toBeInTheDocument()
  })

  it("marca una acción vetada (sin acción final)", () => {
    lista([{ id_decision: "s3", activo: "x", resultado_filtro: "veta", accion_propuesta: "AISLAR_NODO", accion_final: null }])
    expect(within(boton("x")).getByText("AISLAR_NODO")).toBeInTheDocument()
    expect(within(boton("x")).getByText("vetada")).toBeInTheDocument()
  })

  it("el inspector cuenta la decisión en seis pasos", async () => {
    h.detalle = { id_decision: "s1", justificacion: "x", accion_propuesta: "BLOQUEAR_IP", accion_final: "BLOQUEAR_IP", resultado_filtro: "permite",
      orden: { accion_id: "BLOQUEAR_IP", nodo_objetivo: "fw-core" }, ejecucion: { exito: true }, verificacion: { verificado: true } }
    h.decisiones = [{ indice: 1, id_decision: "s1", activo: "web-banking", clase: "vp_intento_acceso", confianza: 0.9, contencion: "contenida" }]
    render(<Decisiones />)
    const pasos = within(await screen.findByRole("list", { name: "Cómo se decidió" })).getAllByRole("listitem")
    expect(pasos.map((p) => p.textContent?.split(/\s/)[0] ?? "")).toHaveLength(6)
    expect(await screen.findByText("Contenida en fw-core")).toBeInTheDocument()
  })

  it("los registros de sistema se ocultan por defecto", () => {
    lista([{ id_decision: "s1", activo: "a1", contencion: "contenida" }, { id_decision: "p1", tipo: "actividad_propia", activo: "web-banking" }])
    expect(screen.queryByText(/actividad propia del MDR/)).not.toBeInTheDocument()
    fireEvent.click(screen.getByRole("checkbox", { name: /Incluir registros del sistema/ }))
    expect(screen.getByText(/actividad propia del MDR/)).toBeInTheDocument()
  })

  it("las cifras y los filtros por desenlace dejan solo lo suyo", () => {
    lista([{ indice: 1, id_decision: "s1", activo: "a1", contencion: "contenida" },
           { indice: 2, id_decision: "s2", activo: "a2", contencion: "fallida" }])
    fireEvent.click(screen.getByRole("button", { name: /^Fallidas$/ }))
    expect(screen.queryByRole("button", { name: /ver detalle de a1/i })).not.toBeInTheDocument()
    expect(boton("a2")).toBeInTheDocument()
    fireEvent.click(screen.getByRole("button", { name: /^Contención fallida/ }))     // la cifra activa lo quita
    expect(boton("a1")).toBeInTheDocument()
  })
})

describe("Identidad de las filas", () => {
  beforeEach(() => { h.detalle = { id_decision: "s1", justificacion: "x", orden: null } })

  it("dos registros con el mismo id no se abren juntos ni chocan sus claves", async () => {
    const err = vi.spyOn(console, "error").mockImplementation(() => {})
    h.decisiones = [{ indice: 4, id_decision: "s1", activo: "a1", clase: "vp_intento_acceso" },
                    { indice: 9, id_decision: "s1", activo: "a2", clase: "vp_intento_acceso" }]
    render(<Decisiones />)
    fireEvent.click(boton("a1"))
    expect(await screen.findAllByText("Justificación")).toHaveLength(1)
    expect(err.mock.calls.some((c) => String(c[0]).includes("same key"))).toBe(false)
    err.mockRestore()
  })

  it("la fila abierta sigue en su decisión cuando la ventana se desliza", async () => {
    h.decisiones = [{ indice: 1, id_decision: "s1", activo: "a1" }, { indice: 2, id_decision: "s2", activo: "a2" }]
    const { rerender } = render(<Decisiones />)
    fireEvent.click(boton("a2"))
    await screen.findByText("Justificación")
    h.decisiones = [{ indice: 2, id_decision: "s2", activo: "a2" }, { indice: 3, id_decision: "s3", activo: "a3" }]
    rerender(<Decisiones />)
    expect(boton("a2")).toHaveAttribute("aria-current", "true")
  })
})

describe("Detalle de un registro con id repetido", () => {
  it("pide el detalle por el índice de la fila, no solo por el id", async () => {
    h.pedidos = []
    h.detalle = { id_decision: "s1", justificacion: "x", orden: null }
    render(<InspectorDecision d={{ id_decision: "s1", indice: 4 }} />)
    await screen.findByText("Justificación")
    expect(h.pedidos[0]).toEqual(["s1", 4])
  })

  it("con un equipo filtra y muestra una etiqueta que se puede quitar", () => {
    h.decisiones = [{ id_decision: "s1", clase: "vp_intento_acceso", activo: "web-banking", relaciones: { "web-banking": ["objetivo"] } },
                    { id_decision: "s2", clase: "vp_intento_acceso", activo: "api-movil", relaciones: { "api-movil": ["objetivo"] } }]
    const quitar = vi.fn()
    render(<Decisiones equipo="web-banking" onQuitarEquipo={quitar} />)
    expect(screen.getAllByText("web-banking").length).toBeGreaterThan(1)
    expect(screen.queryByText("api-movil")).not.toBeInTheDocument()
    fireEvent.click(screen.getByRole("button", { name: /Quitar el filtro de equipo/ }))
    expect(quitar).toHaveBeenCalled()
  })
})

// C3 de la auditoría: cada decisión se abre con un botón real (teclado y foco).
describe("Lista accesible por teclado", () => {
  it("cada decisión es un botón enfocable y declara cuál está abierta", () => {
    h.decisiones = [{ indice: 1, id_decision: "s1", clase: "vp_intento_acceso", activo: "srv", prioridad: 2 },
                    { indice: 2, id_decision: "s2", clase: "vp_intento_acceso", activo: "otro", prioridad: 2 }]
    render(<Decisiones />)
    expect(boton("otro")).toHaveAttribute("aria-current", "true")         // la más reciente, arriba y abierta por defecto
    fireEvent.click(boton("srv"))
    expect(boton("srv")).toHaveAttribute("aria-current", "true")
    expect(boton("otro")).toHaveAttribute("aria-current", "false")
  })
})

describe("Decisiones paginadas", () => {
  it("muestra 25 por página y «Siguiente» avanza", () => {
    h.decisiones = Array.from({ length: 30 }, (_, i) => (
      { indice: 100 + i, id_decision: `s${100 + i}`, clase: "vp_intento_acceso", activo: `eq${100 + i}`, prioridad: 3 }))
    render(<Decisiones />)
    expect(screen.getByRole("button", { name: /ver detalle de eq129/i })).toBeInTheDocument()   // pág. 1: lo más nuevo
    expect(screen.queryByRole("button", { name: /ver detalle de eq100/i })).not.toBeInTheDocument()
    expect(screen.getByText(/Página 1 de 2/)).toBeInTheDocument()
    fireEvent.click(screen.getByRole("button", { name: "Siguiente" }))
    expect(screen.getByRole("button", { name: /ver detalle de eq100/i })).toBeInTheDocument()    // pág. 2: lo más viejo
    expect(screen.queryByRole("button", { name: /ver detalle de eq129/i })).not.toBeInTheDocument()
  })

  it("lo más reciente arriba, como en Trazas (24/11)", () => {
    h.decisiones = [1, 2, 3].map((i) => ({ indice: i, id_decision: `d${i}`, clase: "vp_intento_acceso", activo: `eq${i}`, prioridad: 2,
      timestamp: `2026-11-24T10:0${i}:00Z` }))
    render(<Decisiones />)
    const filas = screen.getAllByRole("button", { name: /ver detalle de eq/i }).map((b) => b.getAttribute("aria-label"))
    expect(filas.map((x) => x?.match(/eq\d/)?.[0])).toEqual(["eq3", "eq2", "eq1"])
  })

  it("con pocas decisiones no hay paginador", () => {
    h.decisiones = [{ indice: 1, id_decision: "s1", clase: "vp_intento_acceso", activo: "srv", prioridad: 2 }]
    render(<Decisiones />)
    expect(screen.queryByRole("button", { name: "Siguiente" })).not.toBeInTheDocument()
  })
})

describe("Detalle: enriquecimiento del origen", () => {
  it("muestra el alcance y «sin geolocalización» del origen de la fila", async () => {
    h.detalle = { id_decision: "s1", justificacion: "x" }
    render(<InspectorDecision d={{ id_decision: "s1", clase: "vp_intento_acceso", activo: "web-banking",
      origen_ip: "198.51.100.10",
      enriquecimiento_origen: { alcance: "externo", inventariado: false, clasificacion_ip: "documentacion",
        tercero_confiable: false, legitimo: false, geolocalizable: false, geo: null } }} />)
    expect(await screen.findByText("Origen")).toBeInTheDocument()
    expect(screen.getByText("externo")).toBeInTheDocument()
    expect(screen.getByText(/sin geolocalización/)).toBeInTheDocument()
  })
})

describe("Decisiones: filtro sembrado por navegación", () => {
  it("siembra el filtro de texto con textoInicial (al pivotar desde una IP)", () => {
    h.decisiones = [
      { indice: 1, id_decision: "s1", clase: "vp_intento_acceso", activo: "web-banking", origen_ip: "9.9.9.9", prioridad: 3 },
      { indice: 2, id_decision: "s2", clase: "vp_intento_acceso", activo: "core-db", origen_ip: "1.1.1.1", prioridad: 3 },
    ]
    render(<Decisiones textoInicial="9.9.9.9" />)
    expect(screen.getByRole("button", { name: /ver detalle de web-banking/i })).toBeInTheDocument()
    expect(screen.queryByRole("button", { name: /ver detalle de core-db/i })).not.toBeInTheDocument()
  })
})

describe("Decisiones: origen en vigilancia", () => {
  it("la fila y el bloque de origen lo dicen", async () => {
    h.detalle = { id_decision: "s24" }
    h.watch = [{ indicador: "198.51.100.11", nota: "revertida s4" }]
    h.decisiones = [{ indice: 1, id_decision: "s24", clase: "vp_intento_acceso", activo: "web-banking", origen_ip: "198.51.100.11" }]
    render(<Decisiones />)
    const fila = screen.getByRole("button", { name: /ver detalle de web-banking/i })
    expect(fila.textContent).toContain("⚑")
    fireEvent.click(fila)
    const origen = await screen.findByRole("region", { name: "Origen" })
    expect(within(origen).getByText("⚑ en vigilancia")).toBeInTheDocument()
    expect(within(origen).getByText(/revertida s4/)).toBeInTheDocument()
    h.watch = []
  })
})

describe("Detalle: una decisión revertida", () => {
  const rev = { timestamp: "2026-11-23T15:56:41Z", operador: "ana", motivo: "des-bloqueo individual", indice: 9,
                comando: "iptables -D INPUT -s 10.200.0.11 -j DROP", nodo: "web-banking", codigo: 0 }
  const base = { indice: 4, id_decision: "s22", clase: "vp_intento_acceso", activo: "web-banking", origen_ip: "10.200.0.11",
                 contencion: "contenida", dispositivo: "web-banking", accion_final: "BLOQUEAR_IP", reversion: rev }

  it("cuenta la reversión en su propio paso, con el comando y el enlace a Trazas", async () => {
    h.detalle = { id_decision: "s22" }
    const trazas = vi.fn()
    render(<InspectorDecision d={base} onVerTrazas={trazas} />)
    expect(await screen.findByText("7 pasos")).toBeInTheDocument()
    expect(screen.getByText("iptables -D INPUT -s 10.200.0.11 -j DROP")).toBeInTheDocument()
    expect(screen.getByText(/aplicada · código 0/)).toBeInTheDocument()
    fireEvent.click(screen.getByRole("button", { name: "Ver la reversión en Trazas" }))
    expect(trazas).toHaveBeenCalled()
  })

  it("si el mismo origen volvió a atacar y se contuvo, lo dice", async () => {
    h.detalle = { id_decision: "s22" }
    const despues = { indice: 12, id_decision: "s23", activo: "web-banking", origen_ip: "10.200.0.11",
                      contencion: "contenida", timestamp: "2026-11-23T15:58:00Z" }
    const antes = { ...despues, indice: 2, id_decision: "s20" }               // anterior a la reversión: no cuenta
    render(<InspectorDecision d={base} otras={[antes, despues]} />)
    expect(await screen.findByText(/volvió a atacar y se contuvo de nuevo en s23/)).toBeInTheDocument()
    expect(screen.queryByText(/en s20/)).toBeNull()
  })
})

describe("Detalle: el origen, igual que en Aprobaciones", () => {
  it("IP, equipo atacado, ubicación y lo que ya pasó con ese origen", async () => {
    h.detalle = { id_decision: "s2" }
    const enr = { alcance: "externo", inventariado: false, clasificacion_ip: "documentacion", geolocalizable: false, geo: null }
    h.decisiones = [
      { indice: 1, id_decision: "s1", activo: "atm", clase: "vp_intento_acceso", origen_ip: "198.51.100.7", timestamp: "2026-11-23T10:00:00Z", enriquecimiento_origen: enr },
      { indice: 2, id_decision: "s2", activo: "web-banking", clase: "vp_intento_acceso", origen_ip: "198.51.100.7", timestamp: "2026-11-23T11:00:00Z", enriquecimiento_origen: enr },
    ]
    render(<Decisiones />)
    fireEvent.click(screen.getByRole("button", { name: /ver detalle de web-banking/i }))
    const origen = await screen.findByRole("region", { name: "Origen" })
    expect(within(origen).getByText("198.51.100.7")).toBeInTheDocument()
    expect(within(origen).getByText("→ web-banking")).toBeInTheDocument()
    expect(within(origen).getByText(/📍/)).toBeInTheDocument()
    expect(within(origen).getByText("Lo que ya pasó con este origen")).toBeInTheDocument()
    expect(within(origen).getByText(/^atm · /)).toBeInTheDocument()          // la otra decisión, no esta misma
    expect(within(origen).queryByText(/^web-banking · /)).toBeNull()
  })

  it("sin enriquecimiento, el origen sale igual (como en Aprobaciones)", async () => {
    h.detalle = { id_decision: "s3" }
    h.decisiones = [{ indice: 3, id_decision: "s3", activo: "atm", clase: "vp_intento_acceso", origen_ip: "203.0.113.9" }]
    render(<Decisiones />)
    fireEvent.click(screen.getByRole("button", { name: /ver detalle de atm/i }))
    expect(within(await screen.findByRole("region", { name: "Origen" })).getByText("203.0.113.9")).toBeInTheDocument()
  })
})

describe("Detalle: runbook de la familia", () => {
  it("muestra los pasos recomendados de respuesta de la clase", async () => {
    h.detalle = { id_decision: "s1", justificacion: "x" }
    render(<InspectorDecision d={{ id_decision: "s1", clase: "vp_exfiltracion", activo: "web-banking" }} />)
    expect(await screen.findByText(/Respuesta recomendada \(runbook\)/)).toBeInTheDocument()
    expect(screen.getByText(/Bloquea el destino malicioso/)).toBeInTheDocument()
  })
})

describe("Decisiones: mi cola (asignadas a mí)", () => {
  it("con «Solo mías» deja solo las cuyo caso está asignado al operador actual", async () => {
    const { fijarOperador } = await import("@/api")
    fijarOperador("ana")
    h.decisiones = [
      { indice: 1, id_decision: "s1", clase: "vp_intento_acceso", activo: "web-banking", prioridad: 3 },
      { indice: 2, id_decision: "s2", clase: "vp_intento_acceso", activo: "core-db", prioridad: 3 },
      { indice: 3, id_decision: "s1", tipo: "actualizacion_caso", asignado: "ana", estado: "en_revision" },
    ]
    render(<Decisiones />)
    fireEvent.click(screen.getByRole("checkbox", { name: /Solo mías/i }))
    expect(screen.getByRole("button", { name: /ver detalle de web-banking/i })).toBeInTheDocument()   // s1 → ana
    expect(screen.queryByRole("button", { name: /ver detalle de core-db/i })).not.toBeInTheDocument()  // s2 sin asignar
    fijarOperador("")
  })
})

describe("Decisiones: la nota del analista", () => {
  it("el paso «Analista» muestra las notas del caso de la decisión, con quién las escribió", async () => {
    h.detalle = { id_decision: "s1" }
    h.decisiones = [
      { indice: 1, id_decision: "s1", clase: "vp_intento_acceso", activo: "web-banking", prioridad: 3,
        requiere_humano: true, veredicto_humano: "rechazar", veredicto_por: "ana" },
      { indice: 2, id_decision: "s1", tipo: "actualizacion_caso", nota: "IP de un cliente conocido", operador: "ana" },
      { indice: 3, id_decision: "s2", tipo: "actualizacion_caso", nota: "nota de otra decisión", operador: "luis" },
    ]
    render(<Decisiones />)
    fireEvent.click(screen.getByRole("button", { name: /ver detalle de web-banking/i }))
    expect(await screen.findByText(/IP de un cliente conocido/)).toBeInTheDocument()
    expect(screen.getByText(/IP de un cliente conocido/).closest("li")).toHaveTextContent("ana")
    expect(screen.queryByText(/nota de otra decisión/)).not.toBeInTheDocument()
  })
})

describe("Decisiones: «mi cola» usa el nombre de la sesión", () => {
  it("sin operador la casilla está deshabilitada; con nombre de sesión se habilita y filtra", async () => {
    const { fijarOperador } = await import("@/api")
    fijarOperador("")
    h.decisiones = [
      { indice: 1, id_decision: "s1", clase: "vp_intento_acceso", activo: "web-banking", prioridad: 3 },
      { indice: 2, id_decision: "s2", clase: "vp_intento_acceso", activo: "core-db", prioridad: 3 },
      { indice: 3, id_decision: "s1", tipo: "actualizacion_caso", asignado: "ana", estado: "en_revision" },
    ]
    const { unmount } = render(<Decisiones />)
    expect(screen.getByRole("checkbox", { name: /Solo mías/i })).toBeDisabled()
    unmount()
    fijarOperador("ana")                       // el nombre lo fija la pantalla de acceso, no un campo de la vista
    render(<Decisiones />)
    expect(screen.queryByPlaceholderText("tu nombre")).not.toBeInTheDocument()
    expect(screen.getByRole("checkbox", { name: /Solo mías/i })).toBeEnabled()
    fireEvent.click(screen.getByRole("checkbox", { name: /Solo mías/i }))
    expect(screen.getByRole("button", { name: /ver detalle de web-banking/i })).toBeInTheDocument()
    expect(screen.queryByRole("button", { name: /ver detalle de core-db/i })).not.toBeInTheDocument()
    fijarOperador("")
  })
})
