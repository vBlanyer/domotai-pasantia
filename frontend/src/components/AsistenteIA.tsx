import { useEffect, useRef, useState } from "react"
import { Lock, RefreshCw, Send, ShieldAlert, Sparkles, Trash2 } from "lucide-react"
import {
  getEstadoAsistenteIA, preguntarAsistenteIA,
  type EstadoAsistenteIA, type RespuestaIA, type TurnoIA,
} from "@/api"
import { Cargando, Punto, SinConexion } from "@/components/bits"

type MensajeChat = {
  id: string
  rol: "usuario" | "asistente"
  texto: string
  modelo?: string | null
  latencia_s?: number
}

const STORAGE_KEY_IA = "mdr.asistente_ia.mensajes"
const MAX_MENSAJES_GUARDADOS = 60

function leerMensajesGuardados(): MensajeChat[] {
  try {
    const raw = sessionStorage.getItem(STORAGE_KEY_IA)
    if (!raw) return []
    const arr = JSON.parse(raw)
    if (!Array.isArray(arr)) return []
    return arr
      .filter((m): m is MensajeChat => (
        m && typeof m === "object"
        && typeof m.id === "string"
        && (m.rol === "usuario" || m.rol === "asistente")
        && typeof m.texto === "string"
      ))
      .slice(-MAX_MENSAJES_GUARDADOS)
  } catch {
    return []
  }
}

function guardarMensajes(lista: MensajeChat[]): void {
  try {
    const recortada = lista.slice(-MAX_MENSAJES_GUARDADOS)
    if (recortada.length === 0) sessionStorage.removeItem(STORAGE_KEY_IA)
    else sessionStorage.setItem(STORAGE_KEY_IA, JSON.stringify(recortada))
  } catch { /* modo privado o cuota agotada */ }
}

const SUGERENCIAS: [string, string][] = [
  ["Equipos más atacados", "¿Qué equipos han sido más atacados y qué tipo de ataques recibieron?"],
  ["¿Algún equipo vulnerado?", "¿Hay algún equipo que haya sido vulnerado, comprometido o con contención fallida?"],
  ["Resumen de ataques y MITRE", "Resume los ataques recibidos, las familias de amenazas y las técnicas MITRE ATT&CK detectadas."],
  ["Principales atacantes", "¿Quiénes son los principales atacantes (IPs, países y si están en Watchlist)?"],
  ["Aprobaciones pendientes", "¿Qué aprobaciones pendientes son más urgentes y cuáles tienen riesgo de cascada?"],
  ["Contenciones activas", "¿Qué contenciones están activas en este momento y en qué nodos se aplicaron?"],
  ["Salud y dependencias", "¿Cuál es el estado de salud actual de los servicios y qué dependencias críticas existen en la red?"],
  ["Métricas y SLA", "¿Cómo va el rendimiento del triaje (automático vs. analistas, MTTR, SLA y falsos positivos)?"],
]

// Renderizado seguro (sin HTML crudo) de negritas (**texto**) y código inline (`codigo`).
function TextoEnriquecido({ linea }: { linea: string }) {
  const partes = linea.split(/(\*\*[^*]+\*\*|`[^`]+`)/g)
  return (
    <>
      {partes.map((p, i) => {
        if (p.startsWith("**") && p.endsWith("**") && p.length > 4) {
          return <strong key={i} className="font-semibold text-foreground">{p.slice(2, -2)}</strong>
        }
        if (p.startsWith("`") && p.endsWith("`") && p.length > 2) {
          return <code key={i} className="rounded bg-foreground/10 px-1 py-0.5 font-mono text-[12px]">{p.slice(1, -1)}</code>
        }
        return <span key={i}>{p}</span>
      })}
    </>
  )
}

function RespuestaFormateada({ texto }: { texto: string }) {
  const lineas = texto.split("\n")
  return (
    <div className="space-y-1.5 text-sm leading-relaxed">
      {lineas.map((raw, idx) => {
        const l = raw.trim()
        if (!l) return <div key={idx} className="h-1" />
        if (l.startsWith("### ") || l.startsWith("## ") || l.startsWith("# ")) {
          const contenido = l.replace(/^#{1,3}\s+/, "")
          return <div key={idx} className="pt-1 font-semibold text-foreground"><TextoEnriquecido linea={contenido} /></div>
        }
        if (l.startsWith("- ") || l.startsWith("* ") || l.startsWith("• ")) {
          return (
            <div key={idx} className="flex gap-2 pl-1">
              <span aria-hidden className="text-muted-foreground">•</span>
              <span className="flex-1"><TextoEnriquecido linea={l.slice(2)} /></span>
            </div>
          )
        }
        return <p key={idx}><TextoEnriquecido linea={l} /></p>
      })}
    </div>
  )
}

export function AsistenteIA() {
  const [estado, setEstado] = useState<EstadoAsistenteIA | { error: string; causa?: "auth" | "red" | "http" | "datos" } | null>(null)
  const [comprobando, setComprobando] = useState(false)
  const [mensajes, setMensajes] = useState<MensajeChat[]>(() => leerMensajesGuardados())
  const [pregunta, setPregunta] = useState("")
  const [enviando, setEnviando] = useState(false)
  const [errorChat, setErrorChat] = useState<string | null>(null)
  const finRef = useRef<HTMLDivElement>(null)
  const montadoRef = useRef(true)

  useEffect(() => {
    montadoRef.current = true
    return () => { montadoRef.current = false }
  }, [])

  const actualizarMensajes = (fn: (prev: MensajeChat[]) => MensajeChat[]) => {
    const base = leerMensajesGuardados()
    const next = fn(base).slice(-MAX_MENSAJES_GUARDADOS)
    guardarMensajes(next)
    if (montadoRef.current) setMensajes(next)
  }

  const cargarEstado = async (forzar = false) => {
    setComprobando(true)
    const r = await getEstadoAsistenteIA(forzar)
    setEstado(r)
    setComprobando(false)
  }

  useEffect(() => {
    void cargarEstado(false)
  }, [])

  useEffect(() => {
    finRef.current?.scrollIntoView({ behavior: "smooth" })
  }, [mensajes, enviando])

  if (!estado) return <Cargando />
  if ("error" in estado) return <SinConexion causa={estado.causa} />

  const activo = estado.disponible
  const rd = estado.resumen_datos

  async function enviar(textoDirecto?: string) {
    const q = (textoDirecto ?? pregunta).trim()
    if (!q || enviando || !activo) return
    setErrorChat(null)
    if (textoDirecto === undefined) setPregunta("")

    const historial: TurnoIA[] = mensajes.slice(-6).map((m) => ({ rol: m.rol, texto: m.texto }))
    const idUser = `u-${Date.now()}`
    actualizarMensajes((prev) => [...prev, { id: idUser, rol: "usuario", texto: q }])
    setEnviando(true)

    const r = await preguntarAsistenteIA(q, historial)
    if (montadoRef.current) setEnviando(false)

    if (r.status !== 200) {
      if (!montadoRef.current) return
      const msg = String(r.datos.error ?? "No se pudo obtener respuesta del modelo IA.")
      setErrorChat(msg)
      if (r.status === 503 && r.datos.estado_llm) {
        setEstado((prev) => (prev && !("error" in prev)
          ? { ...prev, ...(r.datos.estado_llm as Partial<EstadoAsistenteIA>) }
          : prev))
      }
      return
    }

    const resp = r.datos as unknown as RespuestaIA
    if (montadoRef.current && resp.resumen_datos) {
      setEstado((prev) => (prev && !("error" in prev) ? { ...prev, resumen_datos: resp.resumen_datos } : prev))
    }
    actualizarMensajes((prev) => [
      ...prev,
      {
        id: `a-${Date.now()}`,
        rol: "asistente",
        texto: resp.respuesta,
        modelo: resp.modelo,
        latencia_s: resp.latencia_s,
      },
    ])
  }

  return (
    <div className="mx-auto max-w-5xl space-y-4 pb-6">
      {/* Cabecera de estado IA + alcance solo lectura */}
      <section aria-label="Estado del Asistente IA" className="rounded-xl border border-border bg-card p-4 shadow-sm">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="space-y-1">
            <div className="flex flex-wrap items-center gap-2">
              <Sparkles className={`size-4 ${activo ? "text-primary" : "text-muted-foreground"}`} aria-hidden />
              <span className="font-heading text-base font-semibold">Asistente IA de consulta</span>
              <span className="inline-flex items-center gap-1 rounded-full border border-border bg-muted/60 px-2 py-0.5 text-[11px] font-medium text-muted-foreground">
                <Lock className="size-3" aria-hidden />
                Solo lectura
              </span>
              <span className={`inline-flex items-center gap-1.5 rounded-full px-2.5 py-0.5 text-xs font-medium ${
                activo ? "bg-ok/15 text-ok" : "bg-critico/15 text-critico"
              }`}>
                <Punto estado={activo ? "ok" : "caido"} />
                {activo
                  ? `IA conectada · ${estado.modelo ?? "LLM"}${estado.modo ? ` (${estado.modo})` : ""}`
                  : "IA desconectada"}
              </span>
            </div>
            <p className="text-xs text-muted-foreground">
              Pregunta sobre ataques recibidos, equipos más atacados, posibles equipos vulnerados, contenciones activas, SLA y topología. No realiza modificaciones ni ejecuta acciones.
            </p>
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              disabled={comprobando}
              onClick={() => { void cargarEstado(true) }}
              className="inline-flex cursor-pointer items-center gap-1.5 rounded-md border border-border bg-background px-2.5 py-1.5 text-xs font-medium hover:bg-muted disabled:opacity-50"
            >
              <RefreshCw className={`size-3.5 ${comprobando ? "animate-spin" : ""}`} aria-hidden />
              {comprobando ? "Comprobando…" : "Comprobar IA"}
            </button>
            {mensajes.length > 0 && (
              <button
                type="button"
                disabled={enviando}
                onClick={() => { actualizarMensajes(() => []); setErrorChat(null) }}
                className="inline-flex cursor-pointer items-center gap-1.5 rounded-md border border-border bg-background px-2.5 py-1.5 text-xs font-medium text-muted-foreground hover:bg-muted hover:text-foreground disabled:opacity-50"
              >
                <Trash2 className="size-3.5" aria-hidden />
                Limpiar chat
              </button>
            )}
          </div>
        </div>

        {rd && (
          <div className="mt-3 flex flex-wrap gap-2 border-t border-border pt-3 text-xs tabular-nums">
            <span className="rounded-md bg-muted/60 px-2.5 py-1 text-muted-foreground">
              <b className="text-foreground">{rd.decisiones}</b> decisiones
            </span>
            <span className="rounded-md bg-muted/60 px-2.5 py-1 text-muted-foreground">
              <b className="text-foreground">{rd.contenciones_activas}</b> contenciones activas
            </span>
            <span className="rounded-md bg-muted/60 px-2.5 py-1 text-muted-foreground">
              <b className="text-foreground">{rd.pendientes}</b> aprobaciones pendientes
            </span>
            {rd.equipos_compromiso > 0 && (
              <span className="rounded-md bg-critico/15 px-2.5 py-1 font-medium text-critico">
                {rd.equipos_compromiso} equipo(s) con señal crítica
              </span>
            )}
            {rd.contenciones_fallidas > 0 && (
              <span className="rounded-md bg-aviso/15 px-2.5 py-1 font-medium text-aviso">
                {rd.contenciones_fallidas} contención(es) fallida(s)
              </span>
            )}
            {rd.servicios_caidos > 0 && (
              <span className="rounded-md bg-critico/15 px-2.5 py-1 font-medium text-critico">
                {rd.servicios_caidos} servicio(s) caído(s)
              </span>
            )}
          </div>
        )}
      </section>

      {/* Bloqueo explícito cuando no hay IA conectada (nunca opera con plantilla) */}
      {!activo && (
        <div role="alert" className="flex items-start gap-3 rounded-xl border border-critico/40 bg-critico/10 p-4 text-sm text-critico">
          <ShieldAlert className="mt-0.5 size-5 shrink-0" aria-hidden />
          <div className="space-y-1">
            <div className="font-semibold">Asistente IA no disponible sin modelo conectado</div>
            <p className="text-xs leading-relaxed">
              {estado.motivo ?? "No se detectó conexión activa con un modelo LLM (local o Pepo). Este asistente no funciona con plantilla."}
            </p>
            <p className="text-xs text-muted-foreground">
              Arranca el daemon con <code className="rounded bg-foreground/10 px-1 font-mono">--con-llm</code> (y <code className="rounded bg-foreground/10 px-1 font-mono">--pepo</code> si usas el servidor remoto) y pulsa <b>Comprobar IA</b>.
            </p>
          </div>
        </div>
      )}

      {/* Preguntas rápidas sugeridas */}
      <section aria-label="Preguntas sugeridas" className="space-y-1.5">
        <div className="text-xs font-medium text-muted-foreground">Preguntas rápidas</div>
        <div className="flex flex-wrap gap-1.5">
          {SUGERENCIAS.map(([etq, texto]) => (
            <button
              key={etq}
              type="button"
              disabled={!activo || enviando}
              onClick={() => { void enviar(texto) }}
              title={texto}
              className="cursor-pointer rounded-full border border-border bg-card px-3 py-1 text-xs text-foreground transition-colors hover:border-primary/50 hover:bg-primary/5 disabled:cursor-not-allowed disabled:opacity-50"
            >
              {etq}
            </button>
          ))}
        </div>
      </section>

      {/* Conversación + entrada integradas en una tarjeta consistente con el resto de vistas */}
      <section aria-label="Conversación del Asistente IA" className="overflow-hidden rounded-xl border border-border bg-card shadow-sm">
        <div className="flex h-[46vh] min-h-[260px] max-h-[520px] flex-col gap-3 overflow-y-auto p-4">
          {mensajes.length === 0 ? (
            <div className="m-auto max-w-md space-y-2 text-center text-sm text-muted-foreground">
              <Sparkles className="mx-auto size-6 text-primary/70" aria-hidden />
              <p className="font-medium text-foreground">
                {activo ? "¿Qué quieres investigar sobre los eventos del MDR?" : "Conecta un modelo IA para empezar a consultar"}
              </p>
              <p className="text-xs">
                Puedes preguntar por ataques recibidos, equipos más atacados, posibles equipos vulnerados, contenciones fallidas, atacantes por IP/país, MITRE ATT&CK o estado de la red.
              </p>
            </div>
          ) : (
            mensajes.map((m) => (
              <div
                key={m.id}
                className={`flex flex-col ${m.rol === "usuario" ? "items-end" : "items-start"}`}
              >
                <div className={`max-w-[88%] rounded-xl px-3.5 py-2.5 ${
                  m.rol === "usuario"
                    ? "bg-primary text-primary-foreground text-sm"
                    : "border border-border bg-muted/35 text-foreground"
                }`}>
                  {m.rol === "usuario" ? (
                    <p className="whitespace-pre-wrap">{m.texto}</p>
                  ) : (
                    <RespuestaFormateada texto={m.texto} />
                  )}
                </div>
                {m.rol === "asistente" && (m.modelo || m.latencia_s != null) && (
                  <span className="mt-1 px-1 font-mono text-[11px] text-muted-foreground">
                    {[m.modelo, m.latencia_s != null ? `${m.latencia_s} s` : null, "solo lectura"].filter(Boolean).join(" · ")}
                  </span>
                )}
              </div>
            ))
          )}
          {enviando && (
            <div role="status" className="inline-flex items-center gap-2 self-start rounded-xl border border-border bg-muted/40 px-3.5 py-2 text-xs text-muted-foreground">
              <RefreshCw className="size-3.5 animate-spin" aria-hidden />
              Consultando telemetría del MDR con {estado.modelo ?? "el modelo IA"}…
            </div>
          )}
          {errorChat && (
            <p role="alert" className="rounded-md border border-critico/40 bg-critico/10 px-3 py-2 text-xs text-critico">
              {errorChat}
            </p>
          )}
          <div ref={finRef} />
        </div>

        {/* Entrada de pregunta */}
        <div className="border-t border-border bg-muted/20 p-3">
          <label htmlFor="asistente-ia-input" className="sr-only">Escribe tu pregunta para el Asistente IA</label>
          <div className="flex items-end gap-2">
            <textarea
              id="asistente-ia-input"
              rows={2}
              maxLength={1500}
              disabled={!activo || enviando}
              value={pregunta}
              onChange={(e) => setPregunta(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter" && !e.shiftKey && !e.nativeEvent.isComposing) {
                  e.preventDefault()
                  if (activo && !enviando && pregunta.trim()) void enviar()
                }
              }}
              placeholder={activo
                ? "Pregunta sobre ataques, equipos más atacados, posibles equipos vulnerados, IPs o estado del MDR… (Enter para enviar)"
                : "Asistente deshabilitado: se requiere conexión activa a un modelo IA."}
              className="flex-1 resize-none rounded-md border border-border bg-background px-3 py-2 text-sm outline-none focus:border-ring disabled:cursor-not-allowed disabled:opacity-60"
            />
            <button
              type="button"
              disabled={!activo || enviando || !pregunta.trim()}
              onClick={() => { void enviar() }}
              className="inline-flex h-10 cursor-pointer items-center gap-1.5 rounded-md bg-primary px-4 text-sm font-medium text-primary-foreground transition-opacity hover:opacity-90 disabled:cursor-not-allowed disabled:opacity-50"
            >
              <Send className="size-4" aria-hidden />
              Preguntar
            </button>
          </div>
          <div className="mt-1.5 flex items-center justify-between text-[11px] text-muted-foreground">
            <span>Solo consulta sobre datos reales del MDR · No modifica configuraciones ni ejecuta acciones.</span>
            <span className="hidden sm:inline">Enter enviar · Shift+Enter nueva línea</span>
          </div>
        </div>
      </section>
    </div>
  )
}
