import { describe, it, expect, vi, beforeEach } from "vitest"
import { render, screen, fireEvent, waitFor, within } from "@testing-library/react"
import { Toaster } from "@/components/ui/toast"
import type { Pendiente } from "@/api"

// Capa de datos simulada: la cola que "devuelve" el sondeo y el POST de aprobar.
const h = vi.hoisted(() => ({ pendientes: [] as unknown[], watch: [] as unknown[], aprobar: vi.fn(), caso: vi.fn(async () => true) }))
vi.mock("@/api", async (orig) => {
  const real = await orig<typeof import("@/api")>()
  return {
  ...real,
  useSondeo: (fn: unknown) => (fn === real.getWatchlist ? h.watch : h.pendientes),
  aprobar: h.aprobar,
  actualizarCaso: h.caso,
  }
})
import { Aprobaciones } from "./Aprobaciones"

const INCID = "⚠ Incidente: 192.168.1.10 -> objetivo-vuln (ssh)"
const MENU = "¿Qué hacer con este incidente?\n  1) aprobar       — ejecuta la acción propuesta\n" +
  "  2) rechazar      — retiene sin ejecutar\n  3) reclasificar  — corrige la clase"
const CLASES = "Nueva clase:\n  1) fp_actividad_legitima\n  2) fp_exposicion_inexistente\n  3) no_soportada"
const tarjeta = (over: Partial<Pendiente> = {}): Pendiente => ({
  id: "7", tipo: "menu", prompt: "Elige [1-3]: ", lineas: [INCID, "Acción sugerida: BLOQUEAR_IP", MENU],
  severidad: 3, suprimidas: 0, paso: 0, ...over,
})
const vista = () => <Toaster><Aprobaciones /></Toaster>
const boton = (nombre: string) => screen.getByRole("button", { name: nombre })
// ids de las pendientes que la bandeja muestra en esta página
const enBandeja = () => [...document.querySelectorAll("[data-pendiente]")].map((e) => e.getAttribute("data-pendiente"))

describe("Aprobaciones: cadena del origen", () => {
  const CAD = {
    regla: "fuerza_bruta→acceso", fase_actual: "acceso", fase_avanzada: true, prioridad_antes: 3,
    fases: [{ fase: "reconocimiento", hora: "2026-11-24T19:18:00Z", id_decision: "d-1", activo: "api-movil", desenlace: "contenida" },
            { fase: "fuerza_bruta", hora: "2026-11-24T19:20:00Z", id_decision: "d-2", activo: "web-banking", desenlace: "contenida" }],
  }
  beforeEach(() => { h.watch = [] })

  it("con cadena, el detalle enseña el bloque con la fase avanzada y la subida de prioridad", () => {
    h.pendientes = [tarjeta({ severidad: 4, origen_ip: "198.51.100.10", activo: "web-banking", cadena: CAD })]
    render(vista())
    const bloque = screen.getByRole("region", { name: "Cadena de este origen" })
    expect(within(bloque).getByText(/Fase avanzada: el atacante ya entró/)).toBeInTheDocument()
    expect(within(bloque).getByText(/Prioridad subida de P3 a P4/)).toBeInTheDocument()
    expect(within(bloque).getByText(/Reconocimiento contra api-movil/)).toBeInTheDocument()
    expect(within(bloque).getByText("esta decisión")).toBeInTheDocument()
  })

  it("sin cadena no hay bloque", () => {
    h.pendientes = [tarjeta({ origen_ip: "198.51.100.10", activo: "web-banking" })]
    render(vista())
    expect(screen.queryByRole("region", { name: "Cadena de este origen" })).not.toBeInTheDocument()
  })

  it("la lista no cambia: ni etiqueta ni filtro «Correlacionadas»", () => {
    h.pendientes = [tarjeta({ origen_ip: "198.51.100.10", activo: "web-banking" })]
    const { unmount } = render(vista())
    const sin = document.querySelector("[data-pendiente]")?.textContent
    unmount()
    h.pendientes = [tarjeta({ origen_ip: "198.51.100.10", activo: "web-banking", cadena: CAD })]
    render(vista())
    expect(document.querySelector("[data-pendiente]")?.textContent).toBe(sin)
    expect(screen.queryByText(/Correlacionadas/)).not.toBeInTheDocument()
  })
})

describe("Aprobaciones: origen en vigilancia", () => {
  it("la tarjeta y su fila lo dicen, con la nota", () => {
    h.watch = [{ indicador: "198.51.100.11", nota: "revertida la contención BLOQUEAR_IP (s4)", agregado_en: "2026-11-23T16:00:00Z" }]
    h.pendientes = [tarjeta({ origen_ip: "198.51.100.11", activo: "web-banking" })]
    render(vista())
    const origen = screen.getByRole("region", { name: "Origen" })
    expect(within(origen).getByText("⚑ en vigilancia")).toBeInTheDocument()
    expect(within(origen).getByText(/revertida la contención BLOQUEAR_IP \(s4\)/)).toBeInTheDocument()
    expect(document.querySelector("[data-pendiente]")?.textContent).toContain("⚑")
    h.watch = []
  })
})

describe("Aprobaciones: equipo comprometido", () => {
  it("la fila no lo marca (D7); el inspector sí lleva la banda de contexto", () => {
    h.pendientes = [tarjeta({ activo: "web-banking", origen_ip: "198.51.100.7",
      compromiso: { activo: "web-banking", estado_activo: "posiblemente_comprometido", texto: "El activo web-banking ya figura como posiblemente comprometido desde 09:10" } } as Partial<Pendiente>)]
    render(vista())
    expect(document.querySelector("[data-pendiente]")?.textContent ?? "").not.toMatch(/comprometido/i)
    expect(screen.getByText("Contexto de post-explotación activo")).toBeInTheDocument()
    h.pendientes = [tarjeta()]
  })
})

describe("Aprobaciones", () => {
  beforeEach(() => { h.aprobar.mockReset(); h.pendientes = [tarjeta()] })

  it("Aprobar envía el paso del menú que se está viendo", () => {
    h.aprobar.mockResolvedValue("ok")
    render(vista())
    fireEvent.click(boton("Aprobar"))
    expect(h.aprobar).toHaveBeenCalledWith("7", "1", 0)
  })

  it("mientras se envía, bloquea la tarjeta y no reenvía", () => {
    h.aprobar.mockReturnValue(new Promise(() => {}))          // el POST no vuelve
    render(vista())
    fireEvent.click(boton("Aprobar"))
    fireEvent.click(boton("Aprobar"))
    expect(h.aprobar).toHaveBeenCalledTimes(1)
    for (const b of ["Aprobar", "Rechazar", "Reclasificar"]) expect(boton(b)).toBeDisabled()
  })

  it("si se aplica, lo confirma y la tarjeta sigue bloqueada hasta salir de la cola", async () => {
    h.aprobar.mockResolvedValue("ok")
    render(vista())
    fireEvent.click(boton("Rechazar"))
    expect(await screen.findByText("Rechazada: se retiene sin ejecutar")).toBeInTheDocument()
    expect(boton("Aprobar")).toBeDisabled()
  })

  it("si el backend la rechaza (409), avisa y reactiva la tarjeta", async () => {
    h.aprobar.mockResolvedValue("fallo")
    render(vista())
    fireEvent.click(boton("Aprobar"))
    expect(await screen.findByText("No se aplicó el veredicto")).toBeInTheDocument()
    await waitFor(() => expect(boton("Aprobar")).toBeEnabled())
  })

  it("Reclasificar deja la tarjeta esperando el menú de clases, sin aviso de éxito", async () => {
    h.aprobar.mockResolvedValue("ok")
    render(vista())
    fireEvent.click(boton("Reclasificar"))
    expect(h.aprobar).toHaveBeenCalledWith("7", "3", 0)
    expect(await screen.findByText(/Cargando las clases/)).toBeInTheDocument()
    expect(boton("Aprobar")).toBeDisabled()                   // cierra la ventana de la carrera (D1)
    expect(screen.queryByText(/Aprobada|Rechazada|Reclasificada/)).not.toBeInTheDocument()
  })

  it("al llegar el menú de clases (paso nuevo) se reactiva y envía ese paso", async () => {
    h.aprobar.mockResolvedValue("ok")
    const { rerender } = render(vista())
    fireEvent.click(boton("Reclasificar"))
    await screen.findByText(/Cargando las clases/)
    h.pendientes = [tarjeta({ paso: 1, lineas: [INCID, CLASES] })]
    rerender(vista())
    const clase = boton("Falso positivo (legítimo)")
    expect(clase).toBeEnabled()
    fireEvent.click(clase)
    expect(h.aprobar).toHaveBeenLastCalledWith("7", "1", 1)
    expect(await screen.findByText("Reclasificada como «Falso positivo (legítimo)»")).toBeInTheDocument()
  })

  it("desde el menú de clases, «Volver» deshace el Reclasificar sin decidir nada", async () => {
    h.aprobar.mockResolvedValue("ok")
    h.pendientes = [tarjeta({ paso: 1, lineas: [INCID, CLASES] })]
    const { rerender } = render(vista())
    fireEvent.click(boton("Volver"))
    expect(h.aprobar).toHaveBeenLastCalledWith("7", "0", 1)
    await screen.findByText(/Volviendo al menú/)
    expect(screen.queryByText(/Reclasificada como/)).not.toBeInTheDocument()
    h.pendientes = [tarjeta({ paso: 2 })]                             // el daemon devuelve el menú
    rerender(vista())
    expect(boton("Aprobar")).toBeEnabled()
  })

  it("la observación para la traza se ve con su rótulo", () => {
    h.pendientes = [tarjeta({ id_decision: "d-1" })]
    render(vista())
    expect(screen.getByText("Observación para la traza")).toBeInTheDocument()
    expect(screen.getByLabelText("Nota para la traza")).toHaveAttribute("rows", "3")
  })

  describe("con riesgo de cascada", () => {
    const CONSEC = "Consecuencia: bloquea a 10.40.0.10 · en cascada: api-movil, middleware"
    beforeEach(() => { h.pendientes = [tarjeta({ lineas: [INCID, CONSEC, MENU] })] })

    it("Aprobar pide confirmación listando los activos y aún no envía", () => {
      render(vista())
      fireEvent.click(boton("Aprobar"))
      const dialogo = screen.getByRole("alertdialog")
      expect(dialogo).toHaveTextContent("api-movil")
      expect(dialogo).toHaveTextContent("middleware")
      expect(h.aprobar).not.toHaveBeenCalled()
    })

    it("confirmar envía el veredicto", () => {
      h.aprobar.mockResolvedValue("ok")
      render(vista())
      fireEvent.click(boton("Aprobar"))
      fireEvent.click(boton("Aprobar igualmente"))
      expect(h.aprobar).toHaveBeenCalledWith("7", "1", 0)
    })

    it("cancelar no envía nada", async () => {
      render(vista())
      fireEvent.click(boton("Aprobar"))
      fireEvent.click(boton("Cancelar"))
      await waitFor(() => expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument())
      expect(h.aprobar).not.toHaveBeenCalled()
    })

    it("Rechazar no pide confirmación (no ejecuta nada)", () => {
      h.aprobar.mockResolvedValue("ok")
      render(vista())
      fireEvent.click(boton("Rechazar"))
      expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument()
      expect(h.aprobar).toHaveBeenCalledWith("7", "2", 0)
    })
  })

  it("rotula la severidad de la tarjeta para priorizar la cola", () => {
    render(vista())
    expect(screen.getByText("P3 · alta")).toBeInTheDocument()
  })

  describe("decisión vetada (sin acción final)", () => {
    const CONSEC = "Consecuencia: (vetada) bloquea a 10.0.0.2 · es el canal de gestión del MDR · en cascada: api-movil"
    beforeEach(() => { h.pendientes = [tarjeta({ accion_final: null, lineas: [INCID, CONSEC, MENU] })] })

    it("Aprobar no pide confirmación de cascada ni promete ejecutar nada", async () => {
      h.aprobar.mockResolvedValue("ok")
      render(vista())
      fireEvent.click(boton("Aprobar"))
      expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument()
      expect(h.aprobar).toHaveBeenCalledWith("7", "1", 0)
      expect(await screen.findByText("Aprobada: la acción está vetada, no se ejecuta nada")).toBeInTheDocument()
      expect(screen.queryByText(/se ejecuta la acción propuesta/)).not.toBeInTheDocument()
    })
  })

  describe("análisis ampliado", () => {
    const AMPLIADO = {
      generado_por: "reglas",
      secciones: [
        { titulo: "Este origen en la última hora", lineas: ["2 alertas más de este origen en la última hora, contra 2 equipos: objetivo-vuln, puesto."] },
        { titulo: "Qué dice el playbook", lineas: ["Filtrado de tráfico entrante: BLOQUEAR_IP."] },
      ],
      comprobar: ["El origen tocó 2 equipos: valora contenerlo en el perímetro, no solo en este equipo."],
      fuentes: ["alertas recibidas por el MDR en la última hora", "corpus del playbook: mapeo-acceso_credenciales"],
    }

    it("muestra las secciones, qué comprobar y de dónde sale, marcado como por reglas", () => {
      h.pendientes = [tarjeta({ analisis_ampliado: AMPLIADO })]
      render(vista())
      const s = screen.getByRole("region", { name: "Análisis ampliado" })
      expect(within(s).getByText("Este origen en la última hora")).toBeInTheDocument()
      expect(within(s).getByText(/contra 2 equipos/)).toBeInTheDocument()
      expect(within(s).getByText("Antes de aprobar, comprueba")).toBeInTheDocument()
      expect(within(s).getByText(/valora contenerlo en el perímetro/)).toBeInTheDocument()
      expect(within(s).getByText(/no cambia la decisión/)).toBeInTheDocument()
      expect(within(s).getByText(/mapeo-acceso_credenciales/)).toBeInTheDocument()
    })

    it("sin análisis (daemon antiguo o falló), la tarjeta sale sin la sección", () => {
      render(vista())
      expect(screen.queryByRole("region", { name: "Análisis ampliado" })).not.toBeInTheDocument()
    })
  })

  it("una escalada (ruta bloqueante) aprueba sin paso", () => {
    h.aprobar.mockResolvedValue("ok")
    h.pendientes = [tarjeta({ tipo: "escalada", prompt: "¿aprobar? [s/N] ", lineas: [], paso: undefined })]
    render(vista())
    fireEvent.click(boton("Aprobar"))
    expect(h.aprobar).toHaveBeenCalledWith("7", "s", undefined)
  })
})

describe("Aprobaciones en bloque", () => {
  beforeEach(() => { h.aprobar.mockReset() })
  it("rechaza varias seleccionadas con una sola acción", async () => {
    h.aprobar.mockResolvedValue("ok")
    h.pendientes = [tarjeta({ id: "7" }), tarjeta({ id: "8" })]
    render(vista())
    const checks = screen.getAllByRole("checkbox", { name: "Seleccionar" })
    fireEvent.click(checks[0]); fireEvent.click(checks[1])
    fireEvent.click(boton("Rechazar las 2"))
    await waitFor(() => expect(h.aprobar).toHaveBeenCalledTimes(2))
    expect(h.aprobar).toHaveBeenCalledWith("7", "2", 0)        // rechazar = opción 2 del menú
    expect(h.aprobar).toHaveBeenCalledWith("8", "2", 0)
  })
})

const ENR_US = { alcance: "externo", inventariado: false, clasificacion_ip: "publica",
  tercero_confiable: false, legitimo: false, geolocalizable: true,
  geo: { pais: "Estados Unidos", codigo: "US", lat: 37, lon: -122 } }
const ENR_RU = { ...ENR_US, geo: { pais: "Rusia", codigo: "RU", lat: 55, lon: 37 } }

describe("Aprobaciones — ubicación y filtro por ubicación", () => {
  beforeEach(() => { h.aprobar.mockReset() })

  it("muestra la ubicación del origen en la tarjeta", () => {
    h.pendientes = [tarjeta({ id: "7", origen_ip: "8.8.8.8", activo: "web-banking", enriquecimiento_origen: ENR_US })]
    render(<Toaster><Aprobaciones /></Toaster>)
    expect(screen.getByText("8.8.8.8")).toBeInTheDocument()
    expect(screen.getAllByText(/Estados Unidos/).length).toBeGreaterThan(0)
    expect(screen.getByText("externo")).toBeInTheDocument()
  })

  it("tiene un filtro PROPIO: al elegir una ubicación deja solo esas", () => {
    h.pendientes = [
      tarjeta({ id: "7", origen_ip: "8.8.8.8", enriquecimiento_origen: ENR_US }),
      tarjeta({ id: "8", origen_ip: "5.45.0.1", enriquecimiento_origen: ENR_RU }),
    ]
    render(<Toaster><Aprobaciones /></Toaster>)
    expect(enBandeja().sort()).toEqual(["7", "8"])
    fireEvent.change(screen.getByLabelText("Filtrar por ubicación"), { target: { value: "Rusia" } })
    expect(enBandeja()).toEqual(["8"])
    expect(screen.getByText("5.45.0.1")).toBeInTheDocument()                    // el inspector pasa a la que queda
    expect(screen.queryByText("8.8.8.8")).not.toBeInTheDocument()
  })

  it("la ubicación de la tarjeta enlaza al filtro (clic → filtra por esa ubicación)", () => {
    h.pendientes = [
      tarjeta({ id: "7", origen_ip: "8.8.8.8", enriquecimiento_origen: ENR_US }),
      tarjeta({ id: "8", origen_ip: "5.45.0.1", enriquecimiento_origen: ENR_RU }),
    ]
    render(<Toaster><Aprobaciones /></Toaster>)
    fireEvent.click(screen.getByRole("button", { name: /5\.45\.0\.1/ }))        // abre la de Rusia en el inspector
    fireEvent.click(screen.getByText(/📍 Rusia · filtrar/))
    expect(enBandeja()).toEqual(["8"])
  })

  it("con paisInicial solo deja las de esa ubicación; el selector refleja el valor", () => {
    h.pendientes = [
      tarjeta({ id: "7", origen_ip: "8.8.8.8", enriquecimiento_origen: ENR_US }),
      tarjeta({ id: "8", origen_ip: "5.45.0.1", enriquecimiento_origen: ENR_RU }),
    ]
    render(<Toaster><Aprobaciones paisInicial="Estados Unidos" /></Toaster>)
    expect((screen.getByLabelText("Filtrar por ubicación") as HTMLSelectElement).value).toBe("Estados Unidos")
    expect(screen.getByText("8.8.8.8")).toBeInTheDocument()
    expect(screen.queryByText("5.45.0.1")).not.toBeInTheDocument()
  })

  it("quitar el filtro llama onQuitarPais", () => {
    const onQuitarPais = vi.fn()
    h.pendientes = [tarjeta({ id: "7", origen_ip: "8.8.8.8", enriquecimiento_origen: ENR_US })]
    render(<Toaster><Aprobaciones paisInicial="Estados Unidos" onQuitarPais={onQuitarPais} /></Toaster>)
    fireEvent.click(screen.getByText(/quitar/))
    expect(onQuitarPais).toHaveBeenCalled()
  })

  it("pagina la cola a 20 tarjetas por página y «Siguiente» avanza", () => {
    h.pendientes = Array.from({ length: 25 }, (_, i) => tarjeta({ id: String(i + 1) }))
    render(vista())
    expect(enBandeja()).toHaveLength(20)
    expect(screen.getByText(/Página 1 de 2/)).toBeInTheDocument()
    fireEvent.click(screen.getByRole("button", { name: "Siguiente" }))
    expect(enBandeja()).toHaveLength(5)
  })
})

describe("Aprobaciones — bandeja e inspector", () => {
  beforeEach(() => { h.aprobar.mockReset(); h.caso.mockClear(); localStorage.clear() })
  const ahora = Date.now()
  const hace = (min: number) => new Date(ahora - min * 60_000).toISOString()

  it("por defecto llega por tiempo: la más reciente primero, sin agrupar", () => {
    h.pendientes = [tarjeta({ id: "1", encolado_en: hace(30), origen_ip: "203.0.113.7" }),
                    tarjeta({ id: "2", encolado_en: hace(1), origen_ip: "203.0.113.8" })]
    render(vista())
    expect(enBandeja()).toEqual(["2", "1"])
    expect(screen.queryByText(/pendientes de la misma campaña/)).not.toBeInTheDocument()
    fireEvent.change(screen.getByLabelText("Ordenar la cola"), { target: { value: "antigua" } })
    expect(enBandeja()).toEqual(["1", "2"])
  })

  it("ordena por urgencia: la fuera de SLA primero, y el inspector abre la más urgente", () => {
    h.pendientes = [tarjeta({ id: "1", severidad: 4, encolado_en: hace(1), origen_ip: "1.1.1.1" }),
                    tarjeta({ id: "2", severidad: 2, encolado_en: hace(30), origen_ip: "2.2.2.2" })]
    render(vista())
    fireEvent.change(screen.getByLabelText("Ordenar la cola"), { target: { value: "urgencia" } })
    expect(enBandeja()).toEqual(["2", "1"])
    expect(within(screen.getByRole("region", { name: "Decisión" })).getByText(/fuera de SLA/)).toBeInTheDocument()
    expect(within(screen.getByRole("region", { name: "Decisión" })).getByText("2.2.2.2")).toBeInTheDocument()
  })

  it("con el teclado: A aprueba la del inspector; J pasa a la siguiente", () => {
    h.aprobar.mockResolvedValue("ok")
    h.pendientes = [tarjeta({ id: "1", origen_ip: "1.1.1.1" }), tarjeta({ id: "2", origen_ip: "2.2.2.2" })]
    render(vista())
    fireEvent.keyDown(window, { key: "j" })
    fireEvent.keyDown(window, { key: "a" })
    expect(h.aprobar).toHaveBeenCalledWith("2", "1", 0)
  })

  it("al decidir salta a la siguiente y la nota va al caso de la decisión", async () => {
    h.aprobar.mockResolvedValue("ok")
    h.pendientes = [tarjeta({ id: "1", id_decision: "d-1", origen_ip: "1.1.1.1" }), tarjeta({ id: "2", origen_ip: "2.2.2.2" })]
    render(vista())
    fireEvent.change(screen.getByLabelText("Nota para la traza"), { target: { value: "IP de un cliente conocido" } })
    fireEvent.click(boton("Rechazar"))
    await waitFor(() => expect(h.caso).toHaveBeenCalledWith("d-1", { nota: "IP de un cliente conocido" }))
    await waitFor(() => expect(within(screen.getByRole("region", { name: "Decisión" })).getByText("2.2.2.2")).toBeInTheDocument())   // el inspector avanzó
  })

  it("confirma que la nota quedó en la traza", async () => {
    h.aprobar.mockResolvedValue("ok")
    h.pendientes = [tarjeta({ id: "1", id_decision: "d-1" })]
    render(vista())
    fireEvent.change(screen.getByLabelText("Nota para la traza"), { target: { value: "cliente conocido" } })
    fireEvent.click(boton("Rechazar"))
    expect(await screen.findByText(/Nota guardada en la traza/)).toBeInTheDocument()
  })

  it("si la nota no se guarda, lo avisa y devuelve el texto para no perderlo", async () => {
    h.aprobar.mockResolvedValue("ok")
    h.caso.mockResolvedValueOnce(false)
    h.pendientes = [tarjeta({ id: "1", id_decision: "d-1" })]
    render(vista())
    fireEvent.change(screen.getByLabelText("Nota para la traza"), { target: { value: "cliente conocido" } })
    fireEvent.click(boton("Rechazar"))
    expect(await screen.findByText("La nota no se guardó")).toBeInTheDocument()
    expect(screen.getByText(/«cliente conocido»/)).toBeInTheDocument()
  })

  it("agrupa por campaña /24 y «seleccionar las N» marca el grupo entero", () => {
    h.pendientes = [tarjeta({ id: "1", origen_ip: "203.0.113.7" }), tarjeta({ id: "2", origen_ip: "203.0.113.88" }),
                    tarjeta({ id: "3", origen_ip: "198.51.100.2" })]
    render(vista())
    fireEvent.change(screen.getByLabelText("Agrupar la cola"), { target: { value: "campana" } })
    expect(screen.getByText(/203\.0\.113\.0\/24 · 2 pendientes/)).toBeInTheDocument()
    fireEvent.click(screen.getByText("seleccionar las 2"))
    expect(screen.getByText("2 seleccionadas")).toBeInTheDocument()
  })

  it("el filtro «Críticas» deja solo las de gravedad máxima", () => {
    h.pendientes = [tarjeta({ id: "1", severidad: 4 }), tarjeta({ id: "2", severidad: 2 })]
    render(vista())
    fireEvent.click(screen.getByRole("button", { name: /Críticas/ }))
    expect(enBandeja()).toEqual(["1"])
  })

  it("agrupa por país y recuerda la elección", () => {
    h.pendientes = [tarjeta({ id: "7", origen_ip: "8.8.8.8", enriquecimiento_origen: ENR_US }),
                    tarjeta({ id: "8", origen_ip: "5.45.0.1", enriquecimiento_origen: ENR_RU })]
    const { unmount } = render(vista())
    fireEvent.change(screen.getByLabelText("Agrupar la cola"), { target: { value: "pais" } })
    expect(screen.getByText(/^Rusia · 1 pendiente/)).toBeInTheDocument()
    unmount()
    render(vista())
    expect((screen.getByLabelText("Agrupar la cola") as HTMLSelectElement).value).toBe("pais")
    localStorage.clear()
  })

  it("navega selección con ↑/↓ y cambia de página con ←/→ sin interferir al escribir en un textarea", () => {
    h.pendientes = Array.from({ length: 25 }, (_, i) => tarjeta({
      id: String(i + 1),
      id_decision: `d-${i + 1}`,
      encolado_en: new Date(Date.now() - i * 1000).toISOString(),
    }))
    render(vista())
    expect(screen.getByText(/Página 1 de 2/)).toBeInTheDocument()
    expect(enBandeja()).toHaveLength(20)

    // ↓ baja de la primera ("1") a la segunda ("2")
    fireEvent.keyDown(window, { key: "ArrowDown" })
    expect(document.querySelector('[data-pendiente="2"] button')).toHaveAttribute("aria-current", "true")

    // ↑ vuelve a "1"
    fireEvent.keyDown(window, { key: "ArrowUp" })
    expect(document.querySelector('[data-pendiente="1"] button')).toHaveAttribute("aria-current", "true")

    // → cambia a la página 2 y selecciona la primera de esa página ("21")
    fireEvent.keyDown(window, { key: "ArrowRight" })
    expect(screen.getByText(/Página 2 de 2/)).toBeInTheDocument()
    expect(document.querySelector('[data-pendiente="21"] button')).toHaveAttribute("aria-current", "true")

    // ← vuelve a la página 1 y selecciona "1"
    fireEvent.keyDown(window, { key: "ArrowLeft" })
    expect(screen.getByText(/Página 1 de 2/)).toBeInTheDocument()
    expect(document.querySelector('[data-pendiente="1"] button')).toHaveAttribute("aria-current", "true")

    // Escribiendo en el textarea de nota, → NO cambia de página
    const nota = screen.getByLabelText("Nota para la traza")
    fireEvent.keyDown(nota, { key: "ArrowRight" })
    expect(screen.getByText(/Página 1 de 2/)).toBeInTheDocument()
  })
})

describe("Aprobaciones: respuesta lateral", () => {
  const MENU4 = MENU + "\n  4) solo bloquear su IP — en web-banking"
  const LAT = { origen: "taquilla", origen_ip: "10.200.0.10", atacado: "web-banking", accion_original: "BLOQUEAR_IP",
    params_original: { ip: "10.200.0.10" }, nodo_original: "web-banking", aislable: true, motivo_no_aislable: null, ejecutor: "fw-core" }
  const lateral = (over = {}, menu = MENU4) => tarjeta({ lineas: [INCID, "Acción sugerida: AISLAR_NODO", menu], activo: "web-banking",
    accion_final: "AISLAR_NODO", origen_ip: "10.200.0.10", lateral: { ...LAT, ...over } })
  beforeEach(() => { h.aprobar.mockReset(); h.watch = [] })

  it("muestra «Por qué es lateral» y el botón de la alternativa", () => {
    h.aprobar.mockResolvedValue("ok")
    h.pendientes = [lateral()]
    render(vista())
    expect(screen.getByText("Por qué es lateral")).toBeInTheDocument()
    expect(screen.getAllByText(/taquilla/).length).toBeGreaterThan(0)
    fireEvent.click(boton("Solo bloquear su IP en web-banking"))
    expect(h.aprobar).toHaveBeenCalledWith("7", "4", 0)
  })

  it("sin lateral no hay bloque ni botón extra", () => {
    h.pendientes = [tarjeta()]
    render(vista())
    expect(screen.queryByText("Por qué es lateral")).not.toBeInTheDocument()
    expect(screen.queryByRole("button", { name: /Solo / })).not.toBeInTheDocument()
  })

  it("aislable falso explica por qué no se puede aislar", () => {
    h.pendientes = [lateral({ aislable: false, motivo_no_aislable: "taquilla es el único acceso del MDR" }, MENU)]
    render(vista())
    expect(screen.getByText(/taquilla es el único acceso del MDR/)).toBeInTheDocument()
    expect(screen.queryByRole("button", { name: /Solo / })).not.toBeInTheDocument()
  })

  it("nombra al origen: «Aprobar: aislar taquilla» y la fila «→ AISLAR_NODO (taquilla)»", () => {
    h.aprobar.mockResolvedValue("ok")
    h.pendientes = [lateral()]
    render(vista())
    const fila = document.querySelector('[data-pendiente="7"]') as HTMLElement
    expect(fila.textContent).toContain("→ AISLAR_NODO (taquilla)")
    expect(screen.queryByRole("button", { name: "Aprobar" })).not.toBeInTheDocument()
    fireEvent.click(boton("Aprobar: aislar taquilla"))
    expect(h.aprobar).toHaveBeenCalledWith("7", "1", 0)
  })

  it("el atajo A sigue aprobando la tarjeta lateral", () => {
    h.aprobar.mockResolvedValue("ok")
    h.pendientes = [lateral()]
    render(vista())
    fireEvent.keyDown(window, { key: "a" })
    expect(h.aprobar).toHaveBeenCalledWith("7", "1", 0)
  })

  it("aislable falso: botón «Aprobar» de siempre y la fila sin origen", () => {
    h.pendientes = [lateral({ aislable: false, motivo_no_aislable: "sin gestión" }, MENU)]
    render(vista())
    expect(boton("Aprobar")).toBeInTheDocument()
    const fila = document.querySelector('[data-pendiente="7"]') as HTMLElement
    expect(fila.textContent).not.toContain("(taquilla)")
  })

  it("MATAR_CONEXION da «Solo cortar su conexión»", () => {
    h.pendientes = [lateral({ accion_original: "MATAR_CONEXION" }, MENU + "\n  4) solo cortar su conexión — en web-banking")]
    render(vista())
    expect(boton("Solo cortar su conexión en web-banking")).toBeInTheDocument()
  })
})
