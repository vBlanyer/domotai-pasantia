import { useEffect, useState } from "react"
import { getMetricas, type Metricas as Datos, type Fallo, type FilaAnalista } from "@/api"
import { Donut, Tendencia, Barras, type Segmento } from "./charts"
import { MatrizAttack } from "./MatrizAttack"
import { CATEGORICO_LIGHT, CATEGORICO_DARK, semantico, type Semantico } from "@/theme"
import { useTema } from "@/tema"
import { Cargando, SinConexion, Vacio, Kpi, Tarjeta } from "./bits"
import { etiquetaClase, colorClase, claseDeFamilia, SIN_NOMBRE } from "@/datos"
import { rangoDe, etiquetaPeriodo, type Preset } from "@/informe"
import { GeneradorInforme } from "./GeneradorInforme"

export type SaltosInforme = {
  onVerDecisiones?: (texto: string, clase?: string) => void
  onVerAprobaciones?: () => void
  onVerRed?: (equipo?: string) => void
  onVerUbicaciones?: () => void
  onVerTrazas?: () => void
  onVerPoliticas?: () => void
}

function EnlaceTarjeta({ onClick, children }: { onClick?: () => void; children: string }) {
  if (!onClick) return null
  return (
    <button type="button" onClick={onClick}
      className="cursor-pointer text-xs font-medium text-primary hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring">
      {children}
    </button>
  )
}

// Veredictos del analista con los colores de estado del modo activo (claro/oscuro).
const VEREDICTO = (S: Semantico) => ({
  aprobar: { nombre: "Aprobadas", fill: S.ok },
  rechazar: { nombre: "Rechazadas", fill: S.critico },
  reclasificar: { nombre: "Reclasificadas", fill: S.aviso },
})

// La vista une las antiguas «Métricas» (en vivo), «Informe» (por periodo, exportable) y «Resumen
// ejecutivo» (fundido el 03/11: mismos datos y controles; sus dos rankings viven aquí).
// Un único efecto decide la fuente: en vivo sondea cada 2 s sin periodo; un periodo hace una
// sola consulta (sin poll de fondo).
type Seleccion = "vivo" | Preset | "rango"

const pct = (x: number) => `${Math.round(x * 100)}%`
const segundos = (x: number | null) => (x == null ? "—" : x < 120 ? `${Math.round(x)} s` : `${Math.round(x / 60)} min`)

// Quién decidió en la cola humana del periodo: veredictos, respuesta mediana y fuera de SLA por analista.
function TablaAnalistas({ filas, onElegir }: { filas: FilaAnalista[]; onElegir?: (analista: string | null) => void }) {
  if (!filas.length) return <p className="py-6 text-center text-sm text-muted-foreground">ninguna decisión pasó por un analista</p>
  const th = "px-3 py-1.5 text-xs font-medium text-muted-foreground"
  return (
    <div className="overflow-x-auto">
      <table className="w-full text-sm tabular-nums">
        <thead><tr className="border-b border-border text-left">
          <th className={th}>Analista</th><th className={`${th} text-right`}>Aprobadas</th><th className={`${th} text-right`}>Rechazadas</th>
          <th className={`${th} text-right`}>Reclasificadas</th><th className={`${th} text-right`}>Respuesta mediana</th><th className={`${th} text-right`}>Fuera de SLA</th>
          {onElegir && <th className="w-6 print:hidden" aria-hidden />}
        </tr></thead>
        <tbody>{filas.map((f) => (
          <tr
            key={f.analista ?? "—"}
            onClick={onElegir ? () => onElegir(f.analista) : undefined}
            tabIndex={onElegir ? 0 : undefined}
            onKeyDown={onElegir ? (e) => {
              if (e.key === "Enter" || e.key === " ") { e.preventDefault(); onElegir(f.analista) }
            } : undefined}
            title={onElegir ? (f.analista ? `Ver decisiones resueltas por ${f.analista}` : "Ver decisiones en la tabla") : undefined}
            className={`border-b border-border last:border-0 ${onElegir ? "group cursor-pointer transition-colors hover:bg-muted/60 focus-visible:bg-muted/60 focus-visible:outline-none print:cursor-auto" : ""}`}
          >
            <td className="px-3 py-1.5">{f.analista ?? <span className="italic text-muted-foreground">{SIN_NOMBRE}</span>}</td>
            <td className="px-3 py-1.5 text-right">{f.aprobar}</td><td className="px-3 py-1.5 text-right">{f.rechazar}</td>
            <td className="px-3 py-1.5 text-right">{f.reclasificar}</td><td className="px-3 py-1.5 text-right">{segundos(f.mediana_seg)}</td>
            <td className={`px-3 py-1.5 text-right ${f.fuera_sla ? "font-medium text-critico" : ""}`}>{f.fuera_sla}</td>
            {onElegir && <td aria-hidden className="pr-2 text-right text-muted-foreground/60 group-hover:text-foreground print:hidden">›</td>}
          </tr>))}</tbody>
      </table>
    </div>
  )
}

export function Metricas(s: SaltosInforme = {}) {
  const oscuro = useTema().oscuro
  const [sel, setSel] = useState<Seleccion>("vivo")
  const [rango, setRango] = useState(() => rangoDe("mes", new Date()))
  const [m, setM] = useState<Datos | Fallo | undefined>()

  useEffect(() => {
    let vivo = true
    const pedir = () =>
      getMetricas(sel === "vivo" ? undefined : { desde: rango.desde, hasta: rango.hasta })
        // Solo re-renderiza si cambió el dato (evita que el sondeo se coma los clics — ver useSondeo).
        .then((r) => { if (vivo) setM((prev) => (JSON.stringify(prev) === JSON.stringify(r) ? prev : r)) })
    pedir()
    if (sel !== "vivo") return () => { vivo = false }
    const id = setInterval(pedir, 2000)
    return () => { vivo = false; clearInterval(id) }
  }, [sel, rango.desde, rango.hasta])

  // El reset a «Cargando» va en el evento que cambia la fuente, no en el efecto (cascading renders).
  const elegir = (s: Seleccion) => {
    if (s !== sel) setM(undefined)
    setSel(s)
    if (s !== "vivo" && s !== "rango") setRango(rangoDe(s, new Date()))
  }
  const fijarRango = (parte: "desde" | "hasta", valor: string) => {
    setM(undefined)
    setRango((r) => ({ ...r, [parte]: valor }))
  }

  const enVivo = sel === "vivo"
  const CAT = oscuro ? CATEGORICO_DARK : CATEGORICO_LIGHT
  const veredictos = VEREDICTO(semantico(oscuro))

  return (
    <div className="space-y-5">
      {/* barra de control — no se imprime */}
      <div className="flex flex-wrap items-center gap-3 print:hidden">
        <div className="flex gap-1 rounded-lg border border-border bg-muted/40 p-1">
          {([["vivo", "En vivo"], ["mes", "Este mes"], ["año", "Este año"], ["rango", "Rango…"]] as const).map(([s, t]) => (
            <button key={s} onClick={() => elegir(s)}
              className={`rounded-md px-3 py-1.5 text-sm transition-colors ${
                sel === s ? "bg-card font-medium text-foreground shadow-sm" : "text-muted-foreground hover:text-foreground"}`}>
              {t}
            </button>
          ))}
        </div>
        {sel === "rango" && (
          <div className="flex items-center gap-2 text-sm">
            <input type="date" value={rango.desde} aria-label="desde"
              onChange={(e) => fijarRango("desde", e.target.value)}
              className="rounded-md border border-border bg-card px-2 py-1" />
            <span className="text-muted-foreground">a</span>
            <input type="date" value={rango.hasta} aria-label="hasta"
              onChange={(e) => fijarRango("hasta", e.target.value)}
              className="rounded-md border border-border bg-card px-2 py-1" />
          </div>
        )}
      </div>

      <GeneradorInforme m={m && !("error" in m) ? m : null} desde={rango.desde} hasta={rango.hasta} enVivo={enVivo} />

      {!m ? <Cargando /> : "error" in m ? <SinConexion causa={m.causa} /> : (
        <article className="space-y-5">
          <header className="flex flex-wrap items-start justify-between gap-4 border-b-2 border-foreground pb-4">
            <div>
              <h1 className="font-heading text-xl font-semibold">Informe de triaje MDR</h1>
              <p className="text-sm text-muted-foreground">Detección gestionada · refinamiento de alertas del SIEM</p>
            </div>
            <div className="text-right text-sm text-muted-foreground">
              <div className="text-base font-semibold text-foreground">
                {enVivo ? "En vivo · sesión actual" : etiquetaPeriodo(m.desde, m.hasta)}
              </div>
              {s.onVerDecisiones ? (
                <button type="button" onClick={() => s.onVerDecisiones!("")}
                  title="Ver todas las decisiones"
                  className="cursor-pointer font-mono text-xs text-muted-foreground underline-offset-2 hover:text-primary hover:underline print:no-underline">
                  {enVivo ? `${m.total} decisiones · sesión actual` : `${m.total} decisiones en el periodo`}
                </button>
              ) : (
                <div className="font-mono text-xs">
                  {enVivo ? `${m.total} decisiones · sesión actual` : `${m.total} decisiones en el periodo`}
                </div>
              )}
            </div>
          </header>

          {m.total === 0 ? (
            <Vacio>{enVivo
              ? "Aún no hay decisiones para medir. Lanza algún ataque y vuelve."
              : "No hay decisiones en este periodo. Prueba otro rango."}</Vacio>
          ) : (
            <>
              <div className="grid grid-cols-2 gap-4 lg:grid-cols-3 print:grid-cols-3">
                <Kpi valor={pct(m.tasa_fp)} etiqueta="tasa de falsos positivos" aviso={m.tasa_fp > 0}
                  onClick={s.onVerDecisiones && (() => s.onVerDecisiones!("fp_"))}
                  title="Ver falsos positivos en Decisiones" />
                <Kpi valor={pct(m.pct_auto)} etiqueta="resuelto sin humano (automatizado)"
                  onClick={s.onVerDecisiones && (() => s.onVerDecisiones!(""))}
                  title="Ver decisiones en Decisiones" />
                <Kpi valor={pct(m.pct_humano ?? 0)} etiqueta="escalado a decisión humana"
                  onClick={s.onVerAprobaciones}
                  title="Abrir cola de Aprobaciones" />
                <Kpi valor={m.mttr_seg != null ? `${m.mttr_seg}s` : "—"} etiqueta="tiempo medio de respuesta (MTTR)"
                  onClick={s.onVerDecisiones && (() => s.onVerDecisiones!(""))}
                  title="Ver historial de decisiones" />
                <Kpi valor={m.mttr_mediano_seg != null ? `${m.mttr_mediano_seg}s` : "—"} etiqueta="MTTR mediano"
                  onClick={s.onVerDecisiones && (() => s.onVerDecisiones!(""))}
                  title="Ver historial de decisiones" />
                <Kpi valor={m.sla_pct != null ? pct(m.sla_pct) : "—"}
                  etiqueta={`dentro de SLA (${Math.round((m.sla_umbral_seg ?? 900) / 60)} min)`}
                  aviso={m.sla_pct != null && m.sla_pct < 1}
                  onClick={s.onVerAprobaciones}
                  title="Revisar tiempos de cola en Aprobaciones" />
                <Kpi valor={String(m.sla_incumplidos ?? 0)} etiqueta="SLA incumplidos" aviso={(m.sla_incumplidos ?? 0) > 0}
                  onClick={s.onVerAprobaciones}
                  title="Abrir Aprobaciones" />
                <Kpi valor={String(m.suprimidas)} etiqueta="alertas de ruido evitadas"
                  onClick={s.onVerTrazas}
                  title="Ver supresiones en Trazas" />
                <Kpi valor={pct(m.tasa_override ?? 0)} etiqueta="corrección del analista (override)" aviso={(m.tasa_override ?? 0) > 0}
                  onClick={s.onVerDecisiones && (() => s.onVerDecisiones!(
                    m.veredictos.rechazar && !m.veredictos.reclasificar ? "rechazar"
                      : m.veredictos.reclasificar && !m.veredictos.rechazar ? "reclasificar" : ""
                  ))}
                  title="Ver decisiones corregidas por analistas" />
              </div>

              <div className="grid grid-cols-1 gap-5 lg:grid-cols-3 print:grid-cols-2">
                <Tarjeta titulo="Decisiones por clase" accion={<EnlaceTarjeta onClick={s.onVerDecisiones && (() => s.onVerDecisiones!(""))}>Decisiones →</EnlaceTarjeta>}>
                  <Donut unidad="decisiones" total={m.total}
                    data={Object.keys(m.por_clase).sort().map((c): Segmento =>
                      ({ clave: c, name: etiquetaClase(c), value: m.por_clase[c], fill: colorClase(c, CAT) }))}
                    onElegir={s.onVerDecisiones && ((clase) => s.onVerDecisiones!("", clase))}
                    tituloAccion={(nombre) => `Ver decisiones de tipo ${nombre}`} />
                </Tarjeta>
                <Tarjeta titulo="Veredictos humanos" accion={<EnlaceTarjeta onClick={s.onVerAprobaciones}>Aprobaciones →</EnlaceTarjeta>}>
                  {m.total - m.auto > 0
                    ? <Donut total={m.total - m.auto} unidad="a humano"
                        data={(Object.keys(veredictos) as (keyof typeof veredictos)[])
                          .filter((v) => m.veredictos[v])
                          .map((v) => ({ clave: v, name: veredictos[v].nombre, value: m.veredictos[v], fill: veredictos[v].fill }))}
                        onElegir={s.onVerDecisiones && ((v) => s.onVerDecisiones!(v))}
                        tituloAccion={(nombre) => `Ver decisiones ${nombre.toLowerCase()}`} />
                    : <p className="py-14 text-center text-sm text-muted-foreground">todo se resolvió automáticamente</p>}
                </Tarjeta>
                <Tarjeta titulo="Decisiones por día" accion={<EnlaceTarjeta onClick={s.onVerDecisiones && (() => s.onVerDecisiones!(""))}>Decisiones →</EnlaceTarjeta>}>
                  {m.por_dia.length
                    ? <Tendencia data={m.por_dia.map((d) => ({ dia: d.dia, n: d.n }))}
                        onElegir={s.onVerDecisiones && ((dia) => s.onVerDecisiones!(dia))} />
                    : <p className="py-16 text-center text-sm text-muted-foreground">sin histórico todavía</p>}
                </Tarjeta>
              </div>

              {/* Rankings de magnitud: activos, familias y ubicaciones (estas dos venían del antiguo
                  «Resumen ejecutivo», fundido aquí: una sola vista de informe). */}
              <div className="grid grid-cols-1 gap-5 lg:grid-cols-3 print:grid-cols-3">
                <Tarjeta titulo="Activos más atacados" accion={<EnlaceTarjeta onClick={s.onVerRed && (() => s.onVerRed!())}>Red →</EnlaceTarjeta>}>
                  {m.top_activos.length
                    ? <Barras data={m.top_activos.map((a) => ({ nombre: a.nombre, n: a.n }))}
                        onElegir={s.onVerRed && ((nombre) => s.onVerRed!(nombre))}
                        tituloAccion={(nombre) => `Ver ${nombre} en Red`} />
                    : <p className="py-10 text-center text-sm text-muted-foreground">sin datos</p>}
                </Tarjeta>
                <Tarjeta titulo="Amenazas por familia" accion={<EnlaceTarjeta onClick={s.onVerPoliticas}>Políticas →</EnlaceTarjeta>}>
                  {(m.por_familia ?? []).length
                    ? <Barras data={(m.por_familia ?? []).map((f) => ({ nombre: f.familia, n: f.n }))}
                        onElegir={s.onVerDecisiones && ((fam) => {
                          const c = claseDeFamilia(fam)
                          if (c) s.onVerDecisiones!("", c)
                          else s.onVerDecisiones!(fam)
                        })}
                        tituloAccion={(fam) => `Ver decisiones de ${fam}`} />
                    : <p className="py-10 text-center text-sm text-muted-foreground">sin datos</p>}
                </Tarjeta>
                <Tarjeta titulo="Orígenes por ubicación" accion={<EnlaceTarjeta onClick={s.onVerUbicaciones}>Ubicaciones →</EnlaceTarjeta>}>
                  {(m.por_pais ?? []).length
                    ? <Barras data={(m.por_pais ?? []).map((p) => ({ nombre: p.pais, n: p.n }))}
                        onElegir={(s.onVerDecisiones || s.onVerUbicaciones) ? ((pais) => {
                          if (pais === "Sin geolocalizar") s.onVerUbicaciones?.()
                          else s.onVerDecisiones?.(pais)
                        }) : undefined}
                        tituloAccion={(pais) => pais === "Sin geolocalizar" ? "Abrir Ubicaciones" : `Ver decisiones desde ${pais}`} />
                    : <p className="py-10 text-center text-sm text-muted-foreground">sin datos</p>}
                </Tarjeta>
              </div>
              {m.por_analista && (     // un daemon anterior no lo trae: mejor no decir «ninguna» en falso
                <Tarjeta titulo="Decisiones por analista" accion={<EnlaceTarjeta onClick={s.onVerDecisiones && (() => s.onVerDecisiones!(""))}>Decisiones →</EnlaceTarjeta>}>
                  <TablaAnalistas filas={m.por_analista}
                    onElegir={s.onVerDecisiones && ((analista) => s.onVerDecisiones!(analista ?? ""))} />
                </Tarjeta>
              )}
              <Tarjeta titulo="Cobertura MITRE ATT&CK (por familia)" accion={<EnlaceTarjeta onClick={s.onVerDecisiones && (() => s.onVerDecisiones!(""))}>Decisiones →</EnlaceTarjeta>}>
                {m.mitre.length
                  ? <MatrizAttack tecnicas={m.mitre} onElegir={s.onVerDecisiones && ((id) => s.onVerDecisiones!(id))} />
                  : <p className="py-10 text-center text-sm text-muted-foreground">sin técnicas registradas</p>}
              </Tarjeta>

              <div className="break-inside-avoid rounded-lg border border-border border-l-4 border-l-primary bg-muted/40 p-4 text-sm">
                <h2 className="mb-1.5 text-sm font-medium text-muted-foreground">Resumen</h2>
                <p>
                  {enVivo ? "En la sesión actual" : "En el periodo"} el MDR procesó <b>{m.total} decisiones</b> refinando
                  las alertas del SIEM: resolvió el <b>{pct(m.pct_auto)}</b> en automático y escaló el{" "}
                  <b>{pct(m.pct_humano ?? 0)}</b> a un analista. La tasa de falsos positivos fue del{" "}
                  <b>{pct(m.tasa_fp)}</b> y se evitaron <b>{m.suprimidas}</b> alertas de ruido. El analista corrigió
                  al motor el <b>{pct(m.tasa_override ?? 0)}</b> de las veces.
                </p>
              </div>

              <footer className="flex flex-wrap justify-between gap-2 border-t border-border pt-3 text-xs text-muted-foreground">
                {s.onVerTrazas ? (
                  <button type="button" onClick={s.onVerTrazas}
                    className="cursor-pointer text-left hover:text-primary hover:underline print:no-underline">
                    Cadena de traza encadenada (SHA-256) · {m.total} registros {enVivo ? "en la sesión" : "en el periodo"}
                  </button>
                ) : (
                  <span>Cadena de traza encadenada (SHA-256) · {m.total} registros {enVivo ? "en la sesión" : "en el periodo"}</span>
                )}
                <span className="font-mono">prototipo MDR · perfil bancario</span>
              </footer>
            </>
          )}
        </article>
      )}
    </div>
  )
}
