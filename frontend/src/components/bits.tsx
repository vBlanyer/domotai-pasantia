import type { ReactNode } from "react"
import { cn } from "@/lib/utils"
import { Badge } from "@/components/ui/badge"
import { nivelPrioridad, textoCausa, type Filtro } from "@/datos"
import type { CausaFallo } from "@/api"

// Barra de filtros (búsqueda + clase) con contador de resultados. Reutilizada por Decisiones y Trazas.
export function BarraFiltros({ f, set, clases, cuenta, equipo, onQuitarEquipo }: {
  f: Filtro; set: (f: Filtro) => void; clases: string[]; cuenta: number
  equipo?: string | null; onQuitarEquipo?: () => void
}) {
  const campo = "h-9 rounded-md border border-border bg-card px-3 text-sm outline-none focus:border-ring"
  return (
    <div className="flex flex-wrap items-center gap-2">
      <input value={f.texto} onChange={(e) => set({ ...f, texto: e.target.value })}
        placeholder="Buscar activo, IP, id…" className={cn(campo, "w-56")} />
      <select value={f.clase} onChange={(e) => set({ ...f, clase: e.target.value })} className={cn(campo, "px-2")}>
        <option value="">Todas las clases</option>
        {clases.map((c) => <option key={c} value={c}>{c}</option>)}
      </select>
      {equipo && (
        <span className="flex items-center gap-1 rounded bg-muted px-2 py-1 text-xs">
          equipo: <b>{equipo}</b>
          <button aria-label="Quitar el filtro de equipo" onClick={onQuitarEquipo} className="ml-1">✕</button>
        </span>
      )}
      <span className="text-xs text-muted-foreground">{cuenta} resultado(s)</span>
    </div>
  )
}

// Punto de estado: verde = ok, ambar = espera humano, rojo = caido/critico.
export function Punto({ estado }: { estado: "ok" | "caido" | "pendiente" }) {
  const color = estado === "ok" ? "bg-ok" : estado === "pendiente" ? "bg-aviso" : "bg-critico"
  return <span className={cn("inline-block size-2 shrink-0 rounded-full", color, estado !== "ok" && "animate-pulse")} />
}

export function Cargando() {
  return <p className="p-6 text-sm text-muted-foreground">cargando…</p>
}

export function Vacio({ children }: { children: ReactNode }) {
  return (
    <div className="rounded-lg border border-dashed border-border/60 p-10 text-center text-sm text-muted-foreground">
      {children}
    </div>
  )
}

// A2: el mensaje nombra la causa real — mandar a arrancar el daemon cuando el problema es el token
// (401) o una respuesta que no valida desorienta al analista en el peor momento.
export function SinConexion({ causa }: { causa?: "auth" | "red" | "http" | "datos" }) {
  const cuerpo = causa === "auth"
    ? <>El daemon rechazó las credenciales (401): revisa el <b>token</b> de la consola (arriba a la derecha).</>
    : causa === "http"
    ? <>El daemon respondió con un error interno (HTTP 5xx): la consola sigue conectada, revisa el registro del servicio.</>
    : causa === "datos"
    ? <>El daemon respondió, pero con datos que este visor no entiende: ¿versiones distintas de visor y daemon?</>
    : <>Sin conexión con el daemon. Arráncalo con <code className="rounded bg-foreground/10 px-1 font-mono text-xs">--web</code> y
      esta vista se reconecta sola.</>
  return (
    <div className="rounded-lg border border-critico/30 bg-critico/5 p-6 text-sm text-critico">
      {cuerpo}
    </div>
  )
}

// C2: al perder la conexión, la vista conserva la última tabla recibida bajo este aviso en vez de
// vaciarse al primer parpadeo de red. `desde` = cuándo llegaron esos datos (hora local del navegador).
export function DatosCongelados({ fallo }: { fallo: { error?: string; causa?: "auth" | "red" | "http" | "datos"; desde?: number } }) {
  const hora = fallo.desde ? new Date(fallo.desde).toLocaleTimeString() : null
  const motivo = fallo.causa === "auth" ? "el daemon rechazó el token (401)"
    : fallo.causa === "http" ? "el daemon devolvió un error interno (HTTP 5xx)"
    : fallo.causa === "datos" ? "la última respuesta no validó"
    : "se perdió la conexión con el daemon"
  return (
    <div className="rounded-md border border-aviso/40 bg-aviso/10 px-3 py-2 text-xs text-aviso">
      ⚠ {motivo} — mostrando los últimos datos recibidos{hora ? ` (${hora})` : ""}.
    </div>
  )
}

// Color de la clase de decision: la amenaza tira a rojo, el FP se apaga, lo enrutado va en pizarra.
export function ClaseBadge({ clase }: { clase?: string | null }) {
  if (!clase) return <span className="text-muted-foreground">—</span>
  if (clase === "amenaza_enrutada")
    return <Badge variant="outline" className="border-enrutado/40 bg-enrutado/15 font-normal text-enrutado">{clase}</Badge>
  const v = clase.startsWith("vp_") ? "destructive"
    : clase.startsWith("fp_") ? "secondary" : "outline"
  return <Badge variant={v as "destructive" | "default" | "secondary" | "outline"} className="font-normal">{clase}</Badge>
}

// Gravedad de la decisión (P1..P4) con su rótulo; el color refuerza, no sustituye al texto.
const TONO_PRIORIDAD = [
  "bg-enrutado/15 text-enrutado",
  "bg-info/15 text-info",
  "bg-aviso/15 text-aviso",
  "bg-critico/15 text-critico",
]
export function Prioridad({ n }: { n?: number | null }) {
  const nivel = nivelPrioridad(n)
  if (!nivel) return <span className="text-muted-foreground">—</span>
  return (
    <span className={cn("whitespace-nowrap rounded px-1.5 py-0.5 text-xs font-medium", TONO_PRIORIDAD[nivel.n - 1])}>
      {nivel.etiqueta}
    </span>
  )
}

// Valor de telemetria (IP, id, hora): monoespaciada, es dato tecnico, no etiqueta decorativa.
export function Dato({ children, className }: { children: ReactNode; className?: string }) {
  return <span className={cn("font-mono text-xs text-muted-foreground", className)}>{children}</span>
}

const RIESGO_CLS: Record<string, string> = {
  bajo: "bg-muted text-muted-foreground",
  medio: "bg-aviso/20 text-aviso",
  alto: "bg-grave/20 text-grave",
  critico: "bg-critico/20 text-critico",
}

// Insignia de riesgo por entidad: nivel + sus factores en el tooltip (asesor, explicable).
export function RiesgoBadge({ r }: { r: { nivel: string; etiqueta: string; factores: string[] } }) {
  return (
    <span title={r.factores.join(" · ")}
      className={cn("whitespace-nowrap rounded px-1.5 py-0.5 text-xs font-medium", RIESGO_CLS[r.nivel] ?? RIESGO_CLS.bajo)}>
      Riesgo: {r.etiqueta}
    </span>
  )
}

// KPI y tarjeta de sección del informe/resumen (compartidos por «Métricas e informe» y «Resumen
// ejecutivo»). `break-inside-avoid` para que no se partan al imprimir a PDF.
export function Kpi({ valor, etiqueta, aviso = false, onClick, title }: {
  valor: string; etiqueta: string; aviso?: boolean; onClick?: () => void; title?: string
}) {
  const contenido = (
    <>
      <div className={`font-heading text-3xl font-semibold tabular-nums ${aviso ? "text-aviso" : ""}`}>{valor}</div>
      <div className="mt-1 text-sm text-muted-foreground">{etiqueta}</div>
    </>
  )
  const base = "rounded-xl border border-border bg-card px-5 py-4 text-center shadow-sm"
  if (onClick) {
    return (
      <button type="button" onClick={onClick} title={title}
        className={cn(base, "w-full cursor-pointer transition-colors hover:border-primary/50 hover:bg-muted/30 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring print:cursor-auto print:border-border print:bg-card")}>
        {contenido}
      </button>
    )
  }
  return <div className={base}>{contenido}</div>
}

export function Tarjeta({ titulo, accion, children }: { titulo: string; accion?: ReactNode; children: ReactNode }) {
  return (
    <section className="min-w-0 break-inside-avoid rounded-xl border border-border bg-card p-5 shadow-sm">
      <div className="mb-4 flex items-center justify-between gap-2">
        <h2 className="text-sm font-medium text-muted-foreground">{titulo}</h2>
        {accion && <div className="shrink-0 print:hidden">{accion}</div>}
      </div>
      {children}
    </section>
  )
}

// Por qué falló, en lenguaje claro. Lo que puede ser un ataque va en rojo y con su marca; el resto,
// con lo que hay que hacer.
export function LineaCausa({ causa, equipo, prefijo }: { causa: CausaFallo; equipo?: string | null; prefijo?: string }) {
  return (
    <div className={cn("rounded border px-2 py-1", causa.posible_ataque ? "border-critico/40 bg-critico/5" : "border-border")}>
      <p className={causa.posible_ataque ? "font-medium text-critico" : "text-foreground"}>
        {causa.posible_ataque && <span className="mr-1.5 rounded bg-critico/15 px-1.5 py-px text-[11px] font-semibold uppercase">posible ataque</span>}
        {prefijo && <span className="text-muted-foreground">{prefijo} </span>}{textoCausa(causa, equipo)}
      </p>
      {causa.evidencia && <p className="font-mono text-[11px] text-muted-foreground [overflow-wrap:anywhere]">{causa.evidencia}</p>}
    </div>
  )
}
