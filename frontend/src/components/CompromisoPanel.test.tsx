import { describe, it, expect, vi, beforeEach } from "vitest"
import { render, screen, fireEvent, waitFor } from "@testing-library/react"
import { BloqueCompromisoEquipo } from "./CompromisoPanel"
import * as api from "@/api"

const COMP_ACTIVO: api.CompromisoActivo = {
  activo: "web-banking",
  ip: "10.10.0.10",
  estado: "posiblemente_comprometido",
  desde: "2026-12-14T10:00:00Z",
  motivo_inicial: "vp_exfiltracion",
  descripcion_inicial: "Señal de post-explotación (vp_exfiltracion) detectada en web-banking",
  historial: [
    { ts: "2026-12-14T10:00:00Z", evento: "apertura_automatica", estado_anterior: "normal", estado_nuevo: "posiblemente_comprometido", operador: "sistema", nota: "Exfiltración C2" },
  ],
}

describe("BloqueCompromisoEquipo", () => {
  beforeEach(() => {
    vi.restoreAllMocks()
  })

  it("muestra estado comprometido, medidas lógicas y permite registrar remediación a un operador", async () => {
    vi.spyOn(api, "puedeOperar").mockReturnValue(true)
    const upd = vi.spyOn(api, "actualizarCompromiso").mockResolvedValue({
      ok: true,
      registro: { ...COMP_ACTIVO, estado: "vigilancia", vigilancia_hasta: "2026-12-16T10:00:00Z" },
      compromisos: [],
    })
    const onAct = vi.fn()

    render(<BloqueCompromisoEquipo activo="web-banking" compromiso={COMP_ACTIVO} onActualizado={onAct} />)
    expect(screen.getByText(/Posiblemente comprometido/i)).toBeTruthy()
    expect(screen.getByText(/origenes_legitimos/i)).toBeTruthy()

    fireEvent.click(screen.getByRole("button", { name: /Registrar remediación/i }))
    fireEvent.click(screen.getByRole("button", { name: /Firmar y aplicar/i }))
    // Exige motivo obligatorio
    expect(screen.getByText(/Escribe el motivo/i)).toBeTruthy()
    expect(upd).not.toHaveBeenCalled()

    fireEvent.change(screen.getByLabelText(/Motivo de remediación/i), { target: { value: "Proceso C2 eliminado y claves rotadas" } })
    fireEvent.click(screen.getByRole("button", { name: /Firmar y aplicar/i }))

    await waitFor(() => expect(upd).toHaveBeenCalledTimes(1))
    expect(upd).toHaveBeenCalledWith(expect.objectContaining({
      activo: "web-banking",
      accion: "remediar",
      criterio: "erradicado",
      horas_vigilancia: 48,
      nota: "Proceso C2 eliminado y claves rotadas",
    }))
    expect(onAct).toHaveBeenCalled()
  })

  it("erradicado sin ninguna verificación marcada no se puede firmar", () => {
    vi.spyOn(api, "puedeOperar").mockReturnValue(true)
    const upd = vi.spyOn(api, "actualizarCompromiso")
    render(<BloqueCompromisoEquipo activo="web-banking" compromiso={COMP_ACTIVO} />)
    fireEvent.click(screen.getByRole("button", { name: /Registrar remediación/i }))
    for (const c of screen.getAllByRole("checkbox")) if ((c as HTMLInputElement).checked) fireEvent.click(c)
    const firmar = screen.getByRole("button", { name: /Firmar y aplicar/i }) as HTMLButtonElement
    expect(firmar.disabled).toBe(true)
    expect(screen.getByText(/Marca al menos una verificación/i)).toBeTruthy()
    fireEvent.click(firmar)
    expect(upd).not.toHaveBeenCalled()
    fireEvent.click(screen.getAllByRole("checkbox")[0])
    expect(firmar.disabled).toBe(false)
  })

  it("bloquea visualmente el cierre cuando el rol es analista (RBAC)", () => {
    vi.spyOn(api, "puedeOperar").mockReturnValue(false)
    vi.spyOn(api, "rolActual").mockReturnValue("analista")

    render(<BloqueCompromisoEquipo activo="web-banking" compromiso={COMP_ACTIVO} />)
    expect(screen.queryByRole("button", { name: /Registrar remediación/i })).toBeNull()
    expect(screen.getByText(/se requiere rol/i)).toBeTruthy()
  })
})
