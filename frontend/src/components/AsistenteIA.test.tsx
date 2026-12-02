import { describe, it, expect, vi, beforeEach } from "vitest"
import { render, screen, fireEvent, waitFor } from "@testing-library/react"

const h = vi.hoisted(() => ({
  estado: vi.fn(),
  preguntar: vi.fn(),
}))
vi.mock("@/api", async (orig) => ({
  ...(await orig<typeof import("@/api")>()),
  getEstadoAsistenteIA: (...a: unknown[]) => h.estado(...a),
  preguntarAsistenteIA: (...a: unknown[]) => h.preguntar(...a),
}))

import { AsistenteIA } from "./AsistenteIA"

describe("AsistenteIA (solo lectura, exclusivo con LLM)", () => {
  beforeEach(() => {
    h.estado.mockReset()
    h.preguntar.mockReset()
    sessionStorage.clear()
    Element.prototype.scrollIntoView = vi.fn()
  })

  it("si no hay modelo IA conectado, bloquea las consultas y explica que no opera con plantilla", async () => {
    h.estado.mockResolvedValue({
      disponible: false,
      modelo: null,
      modo: "desactivado",
      motivo: "El daemon arrancó en modo plantilla (sin --con-llm).",
      resumen_datos: { decisiones: 12, contenciones_activas: 2, pendientes: 1, equipos_compromiso: 0, contenciones_fallidas: 0, servicios_caidos: 0 },
    })
    render(<AsistenteIA />)
    expect(await screen.findByText(/Asistente IA no disponible sin modelo conectado/)).toBeInTheDocument()
    expect(screen.getByText(/modo plantilla/i)).toBeInTheDocument()
    expect(screen.getByLabelText("Escribe tu pregunta para el Asistente IA")).toBeDisabled()
    expect(screen.getByRole("button", { name: "Preguntar" })).toBeDisabled()
    expect(screen.getByRole("button", { name: "Equipos más atacados" })).toBeDisabled()
  })

  it("con IA conectada permite preguntar con Enter o sugerencias y muestra la respuesta", async () => {
    h.estado.mockResolvedValue({
      disponible: true,
      modelo: "soresu-llm",
      modo: "remoto",
      motivo: null,
      resumen_datos: { decisiones: 45, contenciones_activas: 4, pendientes: 2, equipos_compromiso: 1, contenciones_fallidas: 0, servicios_caidos: 0 },
    })
    h.preguntar.mockResolvedValue({
      status: 200,
      datos: {
        respuesta: "**Equipos más atacados:**\n- `web-banking`: 25 eventos\n- `core-db`: 10 eventos",
        modelo: "soresu-llm",
        modo: "remoto",
        latencia_s: 3.4,
      },
    })
    render(<AsistenteIA />)
    expect(await screen.findByText(/IA conectada · soresu-llm/)).toBeInTheDocument()
    expect(screen.getByText("Solo lectura")).toBeInTheDocument()

    const caja = screen.getByLabelText("Escribe tu pregunta para el Asistente IA")
    fireEvent.change(caja, { target: { value: "¿Qué equipos han sido más atacados?" } })
    fireEvent.keyDown(caja, { key: "Enter" })

    await waitFor(() => expect(h.preguntar).toHaveBeenCalledWith("¿Qué equipos han sido más atacados?", []))
    expect(await screen.findByText(/web-banking/)).toBeInTheDocument()
    expect(screen.getByText(/soresu-llm · 3\.4 s · solo lectura/)).toBeInTheDocument()
  })

  it("persiste el historial de chat al cambiar de sección (desmontar y volver a montar) y lo borra con Limpiar chat", async () => {
    h.estado.mockResolvedValue({
      disponible: true,
      modelo: "soresu-llm",
      modo: "remoto",
      motivo: null,
      resumen_datos: { decisiones: 10, contenciones_activas: 1, pendientes: 0, equipos_compromiso: 0, contenciones_fallidas: 0, servicios_caidos: 0 },
    })
    h.preguntar.mockResolvedValue({
      status: 200,
      datos: { respuesta: "El día pico fue 2026-12-02.", modelo: "soresu-llm", modo: "remoto", latencia_s: 2.1 },
    })

    const { unmount } = render(<AsistenteIA />)
    expect(await screen.findByText(/IA conectada · soresu-llm/)).toBeInTheDocument()

    const caja = screen.getByLabelText("Escribe tu pregunta para el Asistente IA")
    fireEvent.change(caja, { target: { value: "¿Cuál fue el día pico?" } })
    fireEvent.keyDown(caja, { key: "Enter" })
    expect(await screen.findByText(/El día pico fue 2026-12-02/)).toBeInTheDocument()

    // Simula cambiar de sección y volver a Asistente IA
    unmount()
    render(<AsistenteIA />)
    expect(await screen.findByText("¿Cuál fue el día pico?")).toBeInTheDocument()
    expect(screen.getByText(/El día pico fue 2026-12-02/)).toBeInTheDocument()

    // Limpiar chat borra el historial persistido
    fireEvent.click(screen.getByRole("button", { name: /Limpiar chat/i }))
    expect(screen.queryByText(/El día pico fue 2026-12-02/)).not.toBeInTheDocument()
    expect(sessionStorage.getItem("mdr.asistente_ia.mensajes")).toBeNull()
  })
})
