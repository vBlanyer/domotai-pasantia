import { describe, it, expect, vi, beforeEach } from "vitest"
import { render, screen, fireEvent, waitFor } from "@testing-library/react"
import { Operadores } from "./Operadores"

const h = vi.hoisted(() => ({
  operadores: [
    {
      id: 1,
      nombre: "admin",
      rol: "admin" as const,
      activo: true,
      creado_en: "2026-12-02T12:00:00Z",
      tokens: [
        {
          id: 10,
          etiqueta: "principal",
          creado_en: "2026-12-02T12:00:00Z",
          expira_en: null,
          revocado_en: null,
          ultimo_uso: "2026-12-02T13:00:00Z",
          estado: "activo" as const,
        },
      ],
    },
  ],
}))

vi.mock("@/api", () => ({
  getOperadores: vi.fn(async () => ({ operadores: h.operadores })),
  crearOperador: vi.fn(async (p: { nombre: string; rol: "admin" | "operador" | "analista"; etiqueta?: string }) => ({
    operador: { id: 2, nombre: p.nombre, rol: p.rol, activo: true, creado_en: "2026-12-02T13:10:00Z" },
    token: { id: 11, etiqueta: p.etiqueta || "principal", expira_en: null, token_plano: "mdr_token_secreto_una_vez" },
  })),
  emitirTokenOperador: vi.fn(async () => ({
    operador: { id: 1, nombre: "admin", rol: "admin", activo: true, creado_en: "2026-12-02T12:00:00Z" },
    token: { id: 12, etiqueta: "rotacion", expira_en: null, token_plano: "mdr_token_rotado_456" },
  })),
  revocarTokenOperador: vi.fn(async () => {}),
  actualizarOperador: vi.fn(async () => {}),
}))

import { crearOperador, revocarTokenOperador, actualizarOperador } from "@/api"

describe("Operadores", () => {
  beforeEach(() => {
    vi.clearAllMocks()
  })

  it("muestra operadores, tokens y permite crear un operador mostrando el token una sola vez", async () => {
    render(<Operadores />)
    expect(await screen.findByText("admin")).toBeInTheDocument()
    expect(screen.getByText("#10")).toBeInTheDocument()

    fireEvent.click(screen.getByRole("button", { name: /Nuevo operador/i }))
    fireEvent.change(screen.getByPlaceholderText("ej. ana.gomez"), { target: { value: "sofia.soc" } })
    fireEvent.click(screen.getByRole("button", { name: /Crear y generar token/i }))

    await waitFor(() => expect(crearOperador).toHaveBeenCalledWith(expect.objectContaining({ nombre: "sofia.soc", rol: "operador" })))
    expect(await screen.findByText("mdr_token_secreto_una_vez")).toBeInTheDocument()
  })

  it("permite revocar un token activo y cambiar el rol de un operador", async () => {
    render(<Operadores />)
    expect(await screen.findByText("admin")).toBeInTheDocument()

    fireEvent.click(screen.getByRole("button", { name: "Revocar" }))
    await waitFor(() => expect(revocarTokenOperador).toHaveBeenCalledWith(10))

    fireEvent.change(screen.getByLabelText("Rol de admin"), { target: { value: "operador" } })
    await waitFor(() => expect(actualizarOperador).toHaveBeenCalledWith({ operador_id: 1, rol: "operador" }))
  })
})
