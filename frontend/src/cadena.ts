// Cadena del origen (backend/mdr/motor/correlacion.CadenaOrigen): textos comunes de Aprobaciones y Decisiones.
import type { Cadena } from "@/api"

const FASES: Record<string, string> = { reconocimiento: "Reconocimiento", fuerza_bruta: "Fuerza bruta", acceso: "Acceso consumado" }
const DESENLACES: Record<string, string> = {
  contenida: "contenida", pendiente: "espera a un analista", rechazada: "rechazada por el analista",
  sin_accion: "sin acción", fallida: "contención fallida",
}

export const etiquetaFase = (f: string) => FASES[f] ?? f
export const textoDesenlace = (d?: string | null) => (d ? DESENLACES[d] ?? d : "")

// «reconocimiento → fuerza bruta → acceso consumado» (sin horas), para el paso «Clasificación»
export const recorridoCadena = (c: Cadena) =>
  [...c.fases.map((f) => f.fase), c.fase_actual].map((f) => etiquetaFase(f).toLowerCase()).join(" → ")

// HH:MM local, igual en cualquier idioma del navegador; vacío si no hay hora válida
export function horaCorta(h?: string | null): string {
  const t = h ? new Date(h) : null
  if (!t || isNaN(t.getTime())) return ""
  const p = (n: number) => String(n).padStart(2, "0")
  return `${p(t.getHours())}:${p(t.getMinutes())}`
}

// «reconocimiento 19:18 → fuerza bruta 19:20 → acceso consumado · fase avanzada»
export function lineaCadena(c: Cadena): string {
  const hora = (h?: string | null) => horaCorta(h)
  const pasos = [...c.fases.map((f) => `${etiquetaFase(f.fase).toLowerCase()} ${hora(f.hora)}`.trim()),
    etiquetaFase(c.fase_actual).toLowerCase()]
  return pasos.join(" → ") + (c.fase_avanzada ? " · fase avanzada" : "")
}
