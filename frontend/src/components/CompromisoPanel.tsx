import { useState } from "react"
import { ShieldAlert, Eye, CheckCircle2, Lock, History } from "lucide-react"
import { actualizarCompromiso, puedeOperar, rolActual, type CompromisoActivo } from "@/api"
import { cn } from "@/lib/utils"

export const ESTADO_COMPROMISO_VISUAL: Record<string, { texto: string; corto: string; pill: string; borde: string }> = {
  posiblemente_comprometido: {
    texto: "Posiblemente comprometido",
    corto: "comprometido",
    pill: "bg-critico/15 text-critico border-critico/35",
    borde: "border-critico/40 bg-critico/5",
  },
  en_investigacion: {
    texto: "En investigación",
    corto: "investigando",
    pill: "bg-critico/15 text-critico border-critico/35",
    borde: "border-critico/35 bg-critico/5",
  },
  vigilancia: {
    texto: "En vigilancia post-remediación",
    corto: "vigilancia",
    pill: "bg-aviso/15 text-aviso border-aviso/35",
    borde: "border-aviso/40 bg-aviso/5",
  },
  normal: {
    texto: "Sin compromiso activo",
    corto: "normal",
    pill: "bg-ok/15 text-ok border-ok/35",
    borde: "border-border bg-muted/30",
  },
}

const VERIFICACIONES = [
  { id: "OBS_PROCESOS", etiqueta: "OBS_PROCESOS (procesos activos)" },
  { id: "OBS_CONEXIONES", etiqueta: "OBS_CONEXIONES (conexiones de red)" },
  { id: "OBS_PUERTOS", etiqueta: "OBS_PUERTOS (puertos en escucha)" },
]

const horaCorta = (ts?: string | null) => {
  if (!ts) return "—"
  const d = new Date(ts)
  return isNaN(d.getTime()) ? ts : new Intl.DateTimeFormat("es", { dateStyle: "short", timeStyle: "short" }).format(d)
}

export function CompromisoBadge({ estado, compacto = false }: { estado?: string | null; compacto?: boolean }) {
  if (!estado || estado === "normal") return null
  const v = ESTADO_COMPROMISO_VISUAL[estado] ?? ESTADO_COMPROMISO_VISUAL.posiblemente_comprometido
  return (
    <span className={cn("inline-flex shrink-0 items-center gap-1 rounded border px-1.5 py-px text-[10.5px] font-medium", v.pill)}>
      {estado === "vigilancia" ? <Eye className="size-2.5" aria-hidden="true" /> : <ShieldAlert className="size-2.5" aria-hidden="true" />}
      {compacto ? v.corto : v.texto}
    </span>
  )
}

export function BloqueCompromisoEquipo({
  activo,
  compromiso,
  esExterno = false,
  onActualizado,
}: {
  activo: string
  compromiso?: CompromisoActivo | null
  esExterno?: boolean
  onActualizado?: (registro: CompromisoActivo) => void
}) {
  const autorizado = puedeOperar()
  const rol = rolActual()
  const [modo, setModo] = useState<null | "remediar" | "marcar">(null)
  const [criterio, setCriterio] = useState<"erradicado" | "reconstruido" | "falso_positivo">("erradicado")
  const [horas, setHoras] = useState<number>(48)
  const [nota, setNota] = useState("")
  const [verifs, setVerifs] = useState<Set<string>>(new Set(["OBS_PROCESOS", "OBS_CONEXIONES"]))
  const [enviando, setEnviando] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [avisoOk, setAvisoOk] = useState<string | null>(null)
  // D5: erradicado exige al menos una verificación (la API también lo rechaza con 400)
  const faltaVerificacion = criterio === "erradicado" && verifs.size === 0

  if (esExterno) return null

  const estado = compromiso?.estado ?? "normal"
  const activoEnSeguimiento = estado === "posiblemente_comprometido" || estado === "en_investigacion" || estado === "vigilancia"
  const vis = ESTADO_COMPROMISO_VISUAL[estado] ?? ESTADO_COMPROMISO_VISUAL.normal

  const toggleVerif = (id: string) => {
    setVerifs((prev) => {
      const next = new Set(prev)
      if (next.has(id)) next.delete(id)
      else next.add(id)
      return next
    })
  }

  const enviar = async (accion: "remediar" | "investigar" | "marcar") => {
    setError(null)
    if (accion !== "investigar" && !nota.trim()) {
      setError("Escribe el motivo / evidencia para dejarlo firmado en la traza SHA-256.")
      return
    }
    setEnviando(true)
    const res = await actualizarCompromiso({
      activo,
      accion,
      ...(accion === "remediar" ? {
        criterio,
        horas_vigilancia: criterio === "erradicado" ? horas : undefined,
        verificaciones: criterio === "erradicado" ? Array.from(verifs) : undefined,
      } : {}),
      nota: nota.trim() || (accion === "investigar" ? "Investigación iniciada por operador." : ""),
    })
    setEnviando(false)
    if (!res.ok) {
      setError(res.error)
      return
    }
    setModo(null)
    setNota("")
    setAvisoOk(`Estado actualizado y firmado en traza: ${ESTADO_COMPROMISO_VISUAL[res.registro.estado]?.texto ?? res.registro.estado}.`)
    onActualizado?.(res.registro)
  }

  if (!activoEnSeguimiento) {
    return (
      <div className="border-t border-border pt-2">
        {avisoOk && <p role="status" className="mb-1.5 text-[11px] font-medium text-ok">{avisoOk}</p>}
        {modo === "marcar" ? (
          <div className="space-y-2 rounded-md border border-critico/35 bg-critico/5 p-2.5 text-xs">
            <div className="font-semibold text-critico">Marcar {activo} como posiblemente comprometido</div>
            <textarea
              value={nota}
              onChange={(e) => setNota(e.target.value)}
              rows={2}
              aria-label="Motivo de marcado manual"
              placeholder="Ej. actividad anómala detectada en revisión forense..."
              className="w-full rounded border border-border bg-card px-2 py-1.5 text-xs outline-none focus:border-primary"
            />
            {error && <p className="text-[11px] text-critico">{error}</p>}
            <div className="flex gap-2">
              <button type="button" disabled={enviando} onClick={() => enviar("marcar")}
                className="rounded-md bg-critico px-2.5 py-1 text-xs font-medium text-white hover:opacity-90 disabled:opacity-50">
                {enviando ? "Guardando…" : "Confirmar marcado"}
              </button>
              <button type="button" onClick={() => { setModo(null); setError(null) }}
                className="rounded-md border border-border bg-card px-2.5 py-1 text-xs hover:bg-muted">
                Cancelar
              </button>
            </div>
          </div>
        ) : autorizado ? (
          <button type="button" onClick={() => setModo("marcar")}
            className="text-xs text-muted-foreground underline-offset-2 hover:text-foreground hover:underline">
            Marcar manualmente como comprometido…
          </button>
        ) : null}
      </div>
    )
  }

  return (
    <section aria-label="Estado de compromiso" className={cn("space-y-2.5 rounded-md border p-3 text-xs", vis.borde)}>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <CompromisoBadge estado={estado} />
        {compromiso?.desde && (
          <span className="text-[11px] text-muted-foreground">desde {horaCorta(compromiso.desde)}</span>
        )}
      </div>

      {avisoOk && <p role="status" className="text-[11px] font-medium text-ok">{avisoOk}</p>}

      {compromiso?.descripcion_inicial && (
        <p className="text-foreground">{compromiso.descripcion_inicial}</p>
      )}

      {estado === "vigilancia" && compromiso?.vigilancia_hasta && (
        <div className="rounded border border-aviso/30 bg-card/80 px-2.5 py-1.5 text-[11px]">
          <span className="font-medium text-aviso">Ventana de vigilancia activa</span> hasta <b>{horaCorta(compromiso.vigilancia_hasta)}</b>.
          Si llega otra señal de post-explotación o movimiento lateral, se reabrirá automáticamente.
        </div>
      )}

      {(estado === "posiblemente_comprometido" || estado === "en_investigacion") && (
        <ul className="space-y-0.5 text-[11px] text-muted-foreground">
          <li>• Confianza en <span className="font-mono">origenes_legitimos</span> suspendida y prioridad +1 en salidas.</li>
          <li>• Sin supresión silenciosa; nuevas alertas escalan con sugerencia de <span className="font-mono">AISLAR_NODO</span>.</li>
          <li>• No se limpia automáticamente por silencio: requiere cierre auditado.</li>
        </ul>
      )}

      {!!compromiso?.reaperturas && (
        <div className="text-[11px] font-medium text-critico">
          Reabierto automáticamente {compromiso.reaperturas} {compromiso.reaperturas === 1 ? "vez" : "veces"} tras nueva actividad en vigilancia.
        </div>
      )}

      {modo === "remediar" ? (
        <div className="space-y-2 rounded-md border border-border bg-card p-2.5">
          <div className="font-semibold text-foreground">Registrar remediación (firmado SHA-256)</div>
          <div className="space-y-1">
            <label className="flex cursor-pointer items-start gap-2">
              <input type="radio" name={`crit-${activo}`} checked={criterio === "erradicado"} onChange={() => setCriterio("erradicado")} className="mt-0.5" />
              <span><b>Erradicado</b> · pasa a vigilancia (24–72 h) tras revisión de solo lectura</span>
            </label>
            <label className="flex cursor-pointer items-start gap-2">
              <input type="radio" name={`crit-${activo}`} checked={criterio === "reconstruido"} onChange={() => setCriterio("reconstruido")} className="mt-0.5" />
              <span><b>Reconstruido</b> · imagen limpia + rotación de credenciales (cierre directo)</span>
            </label>
            <label className="flex cursor-pointer items-start gap-2">
              <input type="radio" name={`crit-${activo}`} checked={criterio === "falso_positivo"} onChange={() => setCriterio("falso_positivo")} className="mt-0.5" />
              <span><b>Falso positivo</b> · actividad autorizada confirmada (cierre directo)</span>
            </label>
          </div>

          {criterio === "erradicado" && (
            <div className="space-y-1.5 rounded border border-border bg-muted/40 p-2">
              <div className="flex items-center justify-between gap-2">
                <span className="text-[11px] text-muted-foreground">Ventana de vigilancia</span>
                <select value={horas} onChange={(e) => setHoras(Number(e.target.value))} aria-label="Horas de vigilancia"
                  className="rounded border border-border bg-card px-2 py-0.5 text-xs">
                  <option value={24}>24 horas</option>
                  <option value={48}>48 horas (recomendado)</option>
                  <option value={72}>72 horas</option>
                </select>
              </div>
              <div className="text-[11px] text-muted-foreground">Verificaciones de solo lectura realizadas:</div>
              <div className="space-y-1">
                {VERIFICACIONES.map((vf) => (
                  <label key={vf.id} className="flex cursor-pointer items-center gap-1.5 text-[11px]">
                    <input type="checkbox" checked={verifs.has(vf.id)} onChange={() => toggleVerif(vf.id)} />
                    <span>{vf.etiqueta}</span>
                  </label>
                ))}
              </div>
            </div>
          )}

          <div>
            <label className="mb-1 block text-[11px] font-medium text-muted-foreground">Motivo y evidencia (obligatorio)</label>
            <textarea
              value={nota}
              onChange={(e) => setNota(e.target.value)}
              rows={2}
              aria-label="Motivo de remediación"
              placeholder="Ej. proceso malicioso detenido, persistencia eliminada y claves rotadas (ticket INC-412)."
              className="w-full rounded border border-border bg-background px-2 py-1.5 text-xs outline-none focus:border-primary"
            />
          </div>

          {error && <p className="text-[11px] text-critico">{error}</p>}
          {faltaVerificacion && (
            <p className="text-[11px] text-aviso">Marca al menos una verificación de solo lectura para dar el equipo por erradicado.</p>
          )}

          <div className="flex flex-wrap gap-2">
            <button type="button" disabled={enviando || faltaVerificacion} onClick={() => enviar("remediar")}
              className="inline-flex items-center gap-1 rounded-md bg-primary px-2.5 py-1 text-xs font-medium text-primary-foreground hover:bg-primary/90 disabled:opacity-50">
              <CheckCircle2 className="size-3.5" aria-hidden="true" />
              {enviando ? "Firmando…" : "Firmar y aplicar"}
            </button>
            <button type="button" onClick={() => { setModo(null); setError(null) }}
              className="rounded-md border border-border bg-card px-2.5 py-1 text-xs hover:bg-muted">
              Cancelar
            </button>
          </div>
        </div>
      ) : autorizado ? (
        <div className="flex flex-wrap gap-2">
          <button type="button" onClick={() => { setModo("remediar"); setError(null) }}
            className="rounded-md bg-primary px-2.5 py-1 text-xs font-medium text-primary-foreground hover:bg-primary/90">
            Registrar remediación
          </button>
          {estado === "posiblemente_comprometido" && (
            <button type="button" disabled={enviando} onClick={() => enviar("investigar")}
              className="rounded-md border border-border bg-card px-2.5 py-1 text-xs hover:bg-muted disabled:opacity-50">
              Pasar a investigación
            </button>
          )}
        </div>
      ) : (
        <div className="flex items-center gap-1.5 rounded border border-border bg-card px-2 py-1.5 text-[11px] text-muted-foreground">
          <Lock className="size-3 shrink-0" aria-hidden="true" />
          <span>Tu rol ({rol ?? "analista"}) es solo consulta: se requiere rol <b>operador</b> o <b>admin</b> para cerrar el compromiso.</span>
        </div>
      )}

      {!!compromiso?.historial?.length && (
        <details className="border-t border-border/70 pt-1.5">
          <summary className="flex cursor-pointer items-center gap-1 text-[11px] font-medium text-muted-foreground">
            <History className="size-3" aria-hidden="true" />
            Historial de compromiso ({compromiso.historial.length})
          </summary>
          <ul className="mt-1.5 space-y-1 text-[11px]">
            {[...compromiso.historial].reverse().slice(0, 8).map((h, i) => (
              <li key={`${h.ts}-${i}`} className="rounded bg-card/70 px-2 py-1">
                <div className="flex justify-between gap-2 text-muted-foreground">
                  <span className="font-medium text-foreground">{h.evento.replace(/_/g, " ")}</span>
                  <span>{horaCorta(h.ts)}</span>
                </div>
                {h.nota && <div className="text-muted-foreground">{h.nota}</div>}
                {h.operador && <div className="text-[10px] text-muted-foreground">por {h.operador}{h.criterio ? ` · ${h.criterio}` : ""}</div>}
              </li>
            ))}
          </ul>
        </details>
      )}
    </section>
  )
}
