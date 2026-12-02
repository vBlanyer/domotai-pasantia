import {
  PieChart, Pie, Cell, ResponsiveContainer, Tooltip,
  AreaChart, Area, BarChart, Bar, XAxis, YAxis, CartesianGrid,
} from "recharts"
import { ejes, tooltipEstilos } from "@/theme"
import { useTema } from "@/tema"

export type Segmento = { name: string; value: number; fill: string; clave?: string }

// Ranking de magnitud: barras horizontales, UNA serie (un solo hue, no categórico). Cuando recibe
// `onElegir`, cada fila completa es pulsable (mismo patrón que el Panel: incluso barras con n=1 se
// pulsan fácil y con teclado).
export function Barras({ data, onElegir, tituloAccion }: {
  data: { nombre: string; n: number }[]
  onElegir?: (nombre: string) => void
  tituloAccion?: (nombre: string) => string
}) {
  const oscuro = useTema().oscuro
  const { grid, texto, serie } = ejes(oscuro)
  if (onElegir) {
    const max = Math.max(1, ...data.map((d) => d.n))
    return (
      <div className="flex flex-col gap-1">
        {data.map((d) => (
          <button
            key={d.nombre}
            type="button"
            onClick={() => onElegir(d.nombre)}
            title={tituloAccion?.(d.nombre)}
            className="group -mx-1.5 grid w-[calc(100%+0.75rem)] cursor-pointer grid-cols-[minmax(0,9rem)_1fr_3.5rem] items-center gap-2 rounded-md px-1.5 py-1.5 text-left text-xs transition-colors hover:bg-muted/60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring print:cursor-auto"
          >
            <span className="truncate text-foreground" title={d.nombre}>{d.nombre}</span>
            <span className="flex h-2.5 overflow-hidden rounded-sm bg-muted">
              <i className="block h-full rounded-sm" style={{ width: `${Math.max(3, (d.n / max) * 100)}%`, background: serie }} />
            </span>
            <span className="flex items-center justify-end gap-1 font-medium tabular-nums">
              {d.n}
              <span aria-hidden className="text-muted-foreground/60 group-hover:text-foreground print:hidden">›</span>
            </span>
          </button>
        ))}
      </div>
    )
  }
  const alto = Math.max(120, data.length * 34 + 16)
  return (
    <ResponsiveContainer width="100%" height={alto}>
      <BarChart data={data} layout="vertical" margin={{ left: 8, right: 28, top: 4, bottom: 4 }}>
        <CartesianGrid stroke={grid} horizontal={false} />
        <XAxis type="number" tick={{ fontSize: 11, fill: texto }} tickLine={false} axisLine={false} allowDecimals={false} />
        <YAxis type="category" dataKey="nombre" width={112} tick={{ fontSize: 11, fill: texto }} tickLine={false} axisLine={false} />
        <Tooltip formatter={(v) => [String(v), "incidentes"]} cursor={{ fill: grid }} {...tooltipEstilos(oscuro)} />
        <Bar dataKey="n" fill={serie} radius={[0, 3, 3, 0]} barSize={16} isAnimationActive={false} />
      </BarChart>
    </ResponsiveContainer>
  )
}

// Donut de magnitud: total al centro, leyenda con cuentas (identidad nunca por color solo).
export function Donut({ data, total, unidad, onElegir, tituloAccion }: {
  data: Segmento[]; total: number; unidad: string
  onElegir?: (clave: string) => void
  tituloAccion?: (nombre: string) => string
}) {
  const oscuro = useTema().oscuro
  return (
    <div className="flex flex-col items-center gap-4 sm:flex-row sm:flex-wrap sm:justify-center">
      <div className="relative aspect-square w-full max-w-[190px] min-w-[120px] shrink [&_svg]:outline-none [&_svg_*]:outline-none [&_.recharts-wrapper]:outline-none">
        <ResponsiveContainer width="100%" height="100%">
          <PieChart accessibilityLayer={false}>
            <Pie data={data} dataKey="value" nameKey="name" innerRadius="66%" outerRadius="94%" paddingAngle={2} strokeWidth={0} isAnimationActive={false}
              rootTabIndex={-1}
              onClick={onElegir ? (_entry, idx) => {
                const seg = data[idx]
                if (seg) onElegir(seg.clave ?? seg.name)
              } : undefined}
              className={onElegir ? "cursor-pointer" : undefined}>
              {data.map((s, i) => <Cell key={i} fill={s.fill} className={onElegir ? "cursor-pointer outline-none" : "outline-none"} />)}
            </Pie>
            <Tooltip formatter={(v, n) => [String(v), String(n)]} {...tooltipEstilos(oscuro)} />
          </PieChart>
        </ResponsiveContainer>
        <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center">
          <span className="font-heading text-3xl font-semibold tabular-nums">{total}</span>
          <span className="text-xs text-muted-foreground">{unidad}</span>
        </div>
      </div>
      <ul className="w-full min-w-0 max-w-[195px] space-y-1 text-sm">
        {data.map((s) => {
          const clave = s.clave ?? s.name
          const contenido = (
            <>
              <span className="size-2.5 shrink-0 rounded-[3px]" style={{ background: s.fill }} />
              <span className="flex-1 truncate text-left text-muted-foreground group-hover:text-foreground">{s.name}</span>
              <span className="flex items-center gap-1 font-medium tabular-nums">
                {s.value}
                {onElegir && <span aria-hidden className="text-muted-foreground/60 group-hover:text-foreground print:hidden">›</span>}
              </span>
            </>
          )
          return (
            <li key={s.name}>
              {onElegir ? (
                <button
                  type="button"
                  onClick={() => onElegir(clave)}
                  title={tituloAccion?.(s.name)}
                  className="group -mx-1.5 flex w-[calc(100%+0.75rem)] cursor-pointer items-center gap-2 rounded-md px-1.5 py-1 transition-colors hover:bg-muted/60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring print:cursor-auto"
                >
                  {contenido}
                </button>
              ) : (
                <div className="flex items-center gap-2 py-0.5">{contenido}</div>
              )}
            </li>
          )
        })}
      </ul>
    </div>
  )
}

// Medidor semicircular: un porcentaje (p. ej. servicios operativos), estilo comercial.
export function Gauge({ pct, color, etiqueta }: { pct: number; color: string; etiqueta: string }) {
  const { oscuro } = useTema()
  const data = [{ value: pct, fill: color }, { value: 100 - pct, fill: ejes(oscuro).relleno }]
  return (
    <div className="relative">
      <ResponsiveContainer width="100%" height={170}>
        <PieChart>
          <Pie data={data} dataKey="value" startAngle={180} endAngle={0} cx="50%" cy="90%" innerRadius={72} outerRadius={98} strokeWidth={0} isAnimationActive={false}>
            {data.map((s, i) => <Cell key={i} fill={s.fill} />)}
          </Pie>
        </PieChart>
      </ResponsiveContainer>
      <div className="pointer-events-none absolute inset-x-0 bottom-3 flex flex-col items-center">
        <span className="font-heading text-4xl font-semibold tabular-nums">{pct}%</span>
        <span className="text-xs text-muted-foreground">{etiqueta}</span>
      </div>
    </div>
  )
}

// Tendencia: una serie, sin leyenda (el título la nombra). Un eje.
export function Tendencia({ data, onElegir }: { data: { dia: string; n: number }[]; onElegir?: (dia: string) => void }) {
  const oscuro = useTema().oscuro
  const { grid, texto, serie } = ejes(oscuro)
  return (
    <div className={`[&_svg]:outline-none [&_svg_*]:outline-none [&_.recharts-wrapper]:outline-none ${onElegir ? "cursor-pointer" : ""}`} title={onElegir ? "Clic en un día para ver sus decisiones" : undefined}>
      <ResponsiveContainer width="100%" height={200}>
        <AreaChart accessibilityLayer={false} data={data} margin={{ left: -18, right: 10, top: 8, bottom: 0 }}
          onClick={onElegir ? (st) => {
            const dia = st?.activeLabel
            if (dia) onElegir(String(dia))
          } : undefined}>
          <CartesianGrid stroke={grid} vertical={false} />
          <XAxis dataKey="dia" tick={{ fontSize: 11, fill: texto }} tickLine={false} axisLine={false} minTickGap={24} />
          <YAxis tick={{ fontSize: 11, fill: texto }} tickLine={false} axisLine={false} allowDecimals={false} width={28} />
          <Tooltip formatter={(v) => [String(v), "decisiones"]} {...tooltipEstilos(oscuro)} />
          <Area type="monotone" dataKey="n" stroke={serie} fill={serie} fillOpacity={0.14} strokeWidth={2}
            dot={false}
            activeDot={onElegir ? { r: 5, cursor: "pointer" } : true}
            isAnimationActive={false} />
        </AreaChart>
      </ResponsiveContainer>
    </div>
  )
}
