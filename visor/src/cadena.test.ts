import { describe, it, expect } from "vitest"
import { etiquetaFase, textoDesenlace, lineaCadena } from "./cadena"

const CAD = {
  regla: "fuerza_bruta→acceso", fase_actual: "acceso", fase_avanzada: true, prioridad_antes: 3,
  fases: [
    { fase: "reconocimiento", hora: "2026-11-24T19:18:00Z", id_decision: "d-1", activo: "api-movil", desenlace: "contenida" },
    { fase: "fuerza_bruta", hora: "2026-11-24T19:20:00Z", id_decision: "d-2", activo: "web-banking", desenlace: "pendiente" },
  ],
}

describe("cadena del origen", () => {
  it("nombra las fases y los desenlaces", () => {
    expect(etiquetaFase("fuerza_bruta")).toBe("Fuerza bruta")
    expect(etiquetaFase("acceso")).toBe("Acceso consumado")
    expect(textoDesenlace("pendiente")).toBe("espera a un analista")
    expect(textoDesenlace("rechazada")).toBe("rechazada por el analista")
  })
  it("la línea lleva las fases con su hora y la actual, y dice si es fase avanzada", () => {
    const l = lineaCadena(CAD)
    expect(l).toMatch(/^reconocimiento \d\d:\d\d → fuerza bruta \d\d:\d\d → acceso consumado · fase avanzada$/)
  })
  it("sin fase avanzada no lo dice", () => {
    const l = lineaCadena({ ...CAD, regla: "reconocimiento→fuerza_bruta", fase_actual: "fuerza_bruta", fase_avanzada: false, fases: [CAD.fases[0]] })
    expect(l).toMatch(/^reconocimiento \d\d:\d\d → fuerza bruta$/)
  })
})
