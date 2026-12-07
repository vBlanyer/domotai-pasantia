import { useEffect, useMemo, useRef, useState } from "react"
import {
  useSondeo, getAsistente, getSugerenciasRangos, escanearRed, guardarBorrador, getPropuestaRed,
  interpretarPromptPerfil, guardarBorradorDesdePerfil,
  type AsistenteEstado, type BorradorRed, type EquipoBorrador, type PropuestaRed, type FalloCon, type Fallo,
  type CampoRechazado, type PropuestaPromptPerfil, type SugerenciasRangos,
} from "@/api"
import { MapaRed } from "@/components/MapaRed"
import "./AsistenteRed.css"

// Asistente de red: Escanear → Revisar lo encontrado → Validar y exportar (plan-asistente-de-red.md, tarea 6).
// La consola PROPONE: los ficheros se descargan y los instala el técnico; nunca se escribe el perfil vivo.

type Paso = 1 | 2 | 3
const PAPELES: [string, string][] = [["servidor", "Servidor"], ["cortafuegos", "Cortafuegos"], ["fragil", "Equipo frágil"], ["desconocido", "¿Desconocido?"]]
const CRITICIDADES: [string, string][] = [["baja", "Baja"], ["media", "Media"], ["alta", "Alta"], ["critica", "Crítica"]]
const RETARDO_MS = 600

function descargar(nombre: string, texto: string, tipo: string) {
  const url = URL.createObjectURL(new Blob([texto], { type: tipo }))
  const a = document.createElement("a")
  a.href = url; a.download = nombre
  document.body.appendChild(a); a.click(); a.remove()
  URL.revokeObjectURL(url)
}

// El borrador del servidor, con lo escrito en los campos RECHAZADOS encima: la tabla enseña lo que se tecleó
// (marcado), no un valor que desaparece; lo demás es lo guardado de verdad.
function conRechazos(b: BorradorRed, cambios: Record<string, Partial<EquipoBorrador>>, rechazados: CampoRechazado[]): BorradorRed {
  if (!rechazados.length) return b
  const equipos = { ...b.equipos }
  for (const r of rechazados) {
    if (!r.campo || !equipos[r.ip]) continue
    const escrito = (cambios[r.ip] as Record<string, unknown> | undefined)?.[r.campo]
    if (escrito !== undefined) equipos[r.ip] = { ...equipos[r.ip], [r.campo]: escrito }
  }
  return { ...b, equipos }
}

// Rechazos vigentes: los de este envío, y los anteriores salvo los campos que este envío sí guardó.
function juntarRechazos(prev: Record<string, Record<string, string>>, cambios: Record<string, Partial<EquipoBorrador>>,
  rechazados: CampoRechazado[]) {
  const sig: Record<string, Record<string, string>> = {}
  for (const [ip, campos] of Object.entries(prev)) {
    const quedan = Object.fromEntries(Object.entries(campos).filter(([c]) => !(c in (cambios[ip] ?? {}))))
    if (Object.keys(quedan).length) sig[ip] = quedan
  }
  for (const r of rechazados) if (r.campo) sig[r.ip] = { ...(sig[r.ip] ?? {}), [r.campo]: r.error }
  return sig
}

function porIp(a: string, b: string) {
  const n = (s: string) => s.split(".").map((x) => x.padStart(3, "0")).join(".")
  return n(a).localeCompare(n(b))
}

function esPrivadaCliente(o: [number, number, number, number]): boolean {
  const [a, b] = o
  return a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127)
}

function normalizarCidr(ipStr: string, prefijo: number): string | null {
  const partes = ipStr.split(".").map(Number)
  if (partes.length !== 4 || partes.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null
  if (!Number.isInteger(prefijo) || prefijo < 0 || prefijo > 32) return null
  const num = (((partes[0] << 24) >>> 0) | (partes[1] << 16) | (partes[2] << 8) | partes[3]) >>> 0
  const mask = prefijo === 0 ? 0 : (0xffffffff << (32 - prefijo)) >>> 0
  const red = (num & mask) >>> 0
  const oct: [number, number, number, number] = [(red >>> 24) & 255, (red >>> 16) & 255, (red >>> 8) & 255, red & 255]
  if (!esPrivadaCliente(oct)) return null
  return `${oct.join(".")}/${prefijo}`
}

/** Extrae rangos IPv4 privados de texto libre, listas, salidas de `ip route` o notación con llaves
 *  como `10.{10,20,30}.0.0/24`. Las IPs privadas sueltas sin máscara se agrupan a `/24`. */
export function extraerRangosTexto(texto: string): { validos: string[]; descartados: string[] } {
  // Expandir llaves tipo 10.{10,20,30}.0.0/24
  const expandido = texto.replace(/(\d{1,3}(?:\.\d{1,3})*\.)\{([\d,\s]+)\}(\.[\d./]+)/g, (_, pre, lista, post) =>
    String(lista).split(",").map((x) => x.trim()).filter(Boolean).map((x) => `${pre}${x}${post}`).join(" "),
  )
  const validos: string[] = []
  const descartados: string[] = []
  const ya = new Set<string>()
  const añadir = (cidr: string) => {
    if (!ya.has(cidr)) { ya.add(cidr); validos.push(cidr) }
  }
  // 1) CIDRs explícitos (x.x.x.x/n)
  const sinCidr = expandido.replace(/\b(\d{1,3}(?:\.\d{1,3}){3})\/(\d{1,2})\b/g, (m, ip, pStr) => {
    const pref = Number(pStr)
    const norm = normalizarCidr(ip, pref)
    if (!norm) { descartados.push(`${m} (no privada)`); return " " }
    if (pref < 22) { descartados.push(`${norm} (más amplia que /22)`); return " " }
    if (pref > 30) { descartados.push(`${norm} (máscara /${pref})`); return " " }
    añadir(norm)
    return " "
  })
  // 2) IPs privadas sueltas (sin máscara) -> agrupar a /24
  for (const m of sinCidr.matchAll(/\b(\d{1,3}(?:\.\d{1,3}){3})\b/g)) {
    const norm = normalizarCidr(m[1], 24)
    if (norm) añadir(norm)
  }
  return { validos, descartados }
}

function Escanear({ est }: { est: AsistenteEstado }) {
  const [rangos, setRangos] = useState<string[] | null>(null)
  const [nuevo, setNuevo] = useState("")
  const [pegarAbierto, setPegarAbierto] = useState(false)
  const [textoPegado, setTextoPegado] = useState("")
  const [notaExtraccion, setNotaExtraccion] = useState<string | null>(null)
  const [sugerencias, setSugerencias] = useState<SugerenciasRangos | null>(null)
  const [detectando, setDetectando] = useState(false)
  const [externo, setExterno] = useState(() => est.descubrimiento?.externo ?? "")
  const [ritmo, setRitmo] = useState<"suave" | "normal">("suave")
  const [lista, setLista] = useState<string | null>(null)
  const [autorizado, setAutorizado] = useState(false)
  const [fusionar, setFusionar] = useState(false)
  const [fallo, setFallo] = useState<string | null>(null)
  const actuales = rangos ?? est.por_defecto.rangos
  const MAX_RANGOS = est.max_rangos ?? 16
  const excesoRangos = actuales.length > MAX_RANGOS
  const rangoAmplio = actuales.find((r) => {
    const m = /\/(\d+)$/.exec(r.trim())
    return m !== null && Number(m[1]) < 22
  })
  // Lista propia: números del 1 al 65535 separados por comas; lo que no lo es se dice (antes se descartaba en silencio
  // y «22,1-1024» escaneaba solo el 22).
  const fichas = lista === null ? [] : lista.split(",").map((x) => x.trim()).filter(Boolean)
  const malPuerto = fichas.find((x) => !/^\d{1,5}$/.test(x) || Number(x) < 1 || Number(x) > 65535)
  const errorPuertos = lista === null ? null : malPuerto !== undefined ? `«${malPuerto}» no es un puerto: números del 1 al 65535 separados por comas, sin intervalos`
    : fichas.length === 0 ? "escribe al menos un puerto" : fichas.length > 100 ? "como mucho 100 puertos" : null
  const listo = autorizado && actuales.length > 0 && !excesoRangos && !rangoAmplio && externo.trim() !== "" && !est.escaneando && !errorPuertos
  const equiposPrevios = est.borrador ? Object.keys(est.borrador.equipos).length : 0

  const incorporarTexto = (crudo: string, limpiarInput: () => void) => {
    const t = crudo.trim()
    if (!t) return
    const { validos, descartados } = extraerRangosTexto(t)
    if (validos.length > 0) {
      const nuevos = validos.filter((r) => !actuales.includes(r))
      const caben = nuevos.slice(0, Math.max(0, MAX_RANGOS - actuales.length))
      if (caben.length) setRangos([...actuales, ...caben])
      const omitidosCupo = nuevos.length - caben.length
      const partes: string[] = []
      if (caben.length) partes.push(`+${caben.length} rango${caben.length === 1 ? "" : "s"} añadido${caben.length === 1 ? "" : "s"}`)
      else partes.push("esos rangos ya estaban en la lista")
      if (omitidosCupo > 0) partes.push(`${omitidosCupo} fuera del límite de ${MAX_RANGOS}`)
      if (descartados.length) partes.push(`descartados: ${descartados.slice(0, 3).join(", ")}`)
      setNotaExtraccion(partes.join(" · "))
      limpiarInput()
      return
    }
    // Entrada simple literal (por compatibilidad si escribió un CIDR no estándar o para que el aviso local lo marque)
    if (!actuales.includes(t) && !/\s/.test(t)) {
      setRangos([...actuales, t])
      setNotaExtraccion(descartados.length ? `Aviso: ${descartados[0]}` : null)
      limpiarInput()
    } else if (descartados.length) {
      setNotaExtraccion(`No se añadió ninguno: ${descartados.slice(0, 3).join(", ")}`)
    } else {
      setNotaExtraccion("No se encontraron rangos IPv4 privados válidos (ej. 10.30.0.0/24).")
    }
  }

  const detectar = async () => {
    setDetectando(true); setFallo(null); setNotaExtraccion(null)
    try {
      const res = await getSugerenciasRangos()
      if ("error" in res) {
        setFallo(res.error)
        return
      }
      setSugerencias(res)
      if (!externo.trim() && res.externo_sugerido) setExterno(res.externo_sugerido)
    } catch (e) {
      setFallo((e as Error).message)
    } finally {
      setDetectando(false)
    }
  }

  const recomendadasPendientes = (sugerencias?.sugeridos ?? [])
    .filter((s) => s.recomendado && !actuales.includes(s.rango))
    .map((s) => s.rango)

  const escanear = async () => {
    setFallo(null)
    const puertos = lista === null ? "comunes" : fichas.map(Number)
    try {
      await escanearRed({
        rangos: actuales, externo: externo.trim(), ritmo, puertos, autorizado,
        ...(fusionar ? { fusionar: true } : {}),
      })
    } catch (e) {
      setFallo((e as Error).message)
    }
  }
  return (
    <div className="asr-dos">
      <section className="asr-tarjeta" aria-labelledby="asr-que">
        <h2 id="asr-que">Qué escanear</h2>
        <div className="asr-campo">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="asr-etq">Rangos de la red del cliente</span>
            <div className="flex items-center gap-2">
              <button type="button" className="asr-sec" disabled={detectando} onClick={detectar}>
                {detectando ? "Detectando…" : "Detectar subredes"}
              </button>
              <button type="button" className="asr-sec" onClick={() => setPegarAbierto((v) => !v)}>
                {pegarAbierto ? "Cerrar pegado" : "Pegar lista / texto"}
              </button>
              {actuales.length > 0 && (
                <button type="button" className="asr-sec" onClick={() => { setRangos([]); setNotaExtraccion(null) }}>
                  Limpiar
                </button>
              )}
              <span className={`asr-mono text-xs ${excesoRangos ? "font-semibold text-critico" : "text-muted-foreground"}`}>
                {actuales.length} / {MAX_RANGOS} rangos
              </span>
            </div>
          </div>
          {sugerencias && (
            <div className="asr-sug" role="region" aria-label="Subredes detectadas">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="text-xs font-medium">
                  Subredes detectadas ({sugerencias.sugeridos.length}) — pulsa para añadir o quitar:
                </span>
                {recomendadasPendientes.length > 0 && (
                  <button
                    type="button"
                    className="asr-sec"
                    onClick={() => {
                      const caben = recomendadasPendientes.slice(0, Math.max(0, MAX_RANGOS - actuales.length))
                      if (caben.length) setRangos([...actuales, ...caben])
                    }}
                  >
                    + Añadir recomendadas ({recomendadasPendientes.length})
                  </button>
                )}
              </div>
              {sugerencias.sugeridos.length > 0 ? (
                <div className="asr-chips">
                  {sugerencias.sugeridos.map((s) => {
                    const yaEsta = actuales.includes(s.rango)
                    return (
                      <button
                        key={s.rango}
                        type="button"
                        className={`asr-sug-chip${yaEsta ? " en-lista" : ""}`}
                        onClick={() => {
                          if (yaEsta) setRangos(actuales.filter((x) => x !== s.rango))
                          else if (actuales.length < MAX_RANGOS) setRangos([...actuales, s.rango])
                        }}
                      >
                        <span>{yaEsta ? "✓ " : "+ "}{s.rango}</span>
                        <span className="asr-sug-etq">{s.etiqueta}</span>
                      </button>
                    )
                  })}
                </div>
              ) : (
                <p className="asr-ayuda">No se detectaron subredes privadas /22–/24 todavía en rutas ni alertas.</p>
              )}
              {(sugerencias.notas ?? []).map((n) => (
                <p key={n} className="asr-ayuda">{n}</p>
              ))}
            </div>
          )}
          {pegarAbierto && (
            <div className="asr-sug">
              <label className="asr-etq" htmlFor="asr-pegar-bloque">
                Pega rangos, una tabla de VLANs, la salida de <code>ip route</code> o notación <code>10.&#123;10,20,30&#125;.0.0/24</code>
              </label>
              <textarea
                id="asr-pegar-bloque"
                className="asr-input asr-bloque"
                placeholder={"10.10.0.0/24, 10.20.0.0/24\n10.{30,40,50,60}.0.0/24"}
                value={textoPegado}
                onChange={(e) => setTextoPegado(e.target.value)}
              />
              <div className="asr-fila">
                <button
                  type="button"
                  className="asr-primario"
                  disabled={!textoPegado.trim()}
                  onClick={() => incorporarTexto(textoPegado, () => { setTextoPegado(""); setPegarAbierto(false) })}
                >
                  Extraer y añadir rangos
                </button>
                <span className="asr-ayuda">Extrae automáticamente los CIDR privados (/22–/24) y convierte IPs sueltas a /24.</span>
              </div>
            </div>
          )}
          <div className="asr-chips">
            {actuales.map((r) => (
              <span key={r} className="asr-chip">{r}
                <button type="button" aria-label={`Quitar ${r}`} onClick={() => setRangos(actuales.filter((x) => x !== r))}>×</button>
              </span>
            ))}
          </div>
          <div className="asr-fila">
            <label className="asr-oculto" htmlFor="asr-nuevo">Añadir rango</label>
            <input
              id="asr-nuevo"
              className="asr-input asr-mono flex-1 min-w-[220px]"
              placeholder="10.30.0.0/24 o varios: 10.{10,20,30}.0.0/24 (Enter)"
              value={nuevo}
              onChange={(e) => setNuevo(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") {
                  e.preventDefault()
                  incorporarTexto(nuevo, () => setNuevo(""))
                }
              }}
            />
            <button
              type="button"
              className="asr-sec"
              disabled={!nuevo.trim() || actuales.length >= MAX_RANGOS}
              onClick={() => incorporarTexto(nuevo, () => setNuevo(""))}
            >
              + Añadir rango
            </button>
          </div>
          {notaExtraccion && <p className="asr-ayuda">{notaExtraccion}</p>}
          <p className="asr-ayuda">Pasan a ser las <b>redes internas</b> del perfil. Acepta varios separados por comas o espacios, <code>10.&#123;10,20&#125;.0.0/24</code> o texto pegado. Solo redes privadas, de /22 como mucho y hasta {MAX_RANGOS} rangos por escaneo.</p>
          {excesoRangos && (
            <p className="asr-error" role="alert">
              Máximo {MAX_RANGOS} rangos por escaneo: quita {actuales.length - MAX_RANGOS} rango{actuales.length - MAX_RANGOS === 1 ? "" : "s"} antes de escanear.
            </p>
          )}
          {rangoAmplio && (
            <p className="asr-error" role="alert">
              «{rangoAmplio}» es más amplio que /22: quítalo y añade las subredes concretas (/22–/24) que quieras escanear.
            </p>
          )}
        </div>
        <div className="asr-campo">
          <label className="asr-etq" htmlFor="asr-gestion">IP del MDR (plano de gestión)</label>
          <input id="asr-gestion" className="asr-input asr-mono" value={est.por_defecto.gestion ?? ""} readOnly />
          <p className="asr-ayuda">La del perfil. Ninguna contención la corta, y la propuesta de política la declara de confianza: el escaneo sale de aquí.</p>
        </div>
        <div className="asr-campo">
          <label className="asr-etq" htmlFor="asr-externo">Dirección de fuera para trazar la salida</label>
          <div className="asr-fila">
            <input id="asr-externo" className="asr-input asr-mono flex-1 min-w-[160px]" placeholder="198.51.100.10" value={externo} onChange={(e) => setExterno(e.target.value)} />
            {sugerencias?.externo_sugerido && externo !== sugerencias.externo_sugerido && (
              <button type="button" className="asr-pill" onClick={() => setExterno(sugerencias.externo_sugerido!)}>
                {sugerencias.externo_sugerido}
              </button>
            )}
            {externo !== "1.1.1.1" && (
              <button type="button" className="asr-pill" onClick={() => setExterno("1.1.1.1")}>1.1.1.1</button>
            )}
          </div>
          <p className="asr-ayuda">El traceroute hacia ella muestra por qué cortafuegos se sale a internet.</p>
        </div>
        <fieldset className="asr-campo">
          <legend className="asr-etq">Ritmo</legend>
          <div className="asr-opciones">
            <label className={`asr-opcion${ritmo === "suave" ? " sel" : ""}`}><input type="radio" name="asr-ritmo" checked={ritmo === "suave"} onChange={() => setRitmo("suave")} />
              <span>Suave (recomendado)<small>Más lento; no satura impresoras ni cámaras.</small></span></label>
            <label className={`asr-opcion${ritmo === "normal" ? " sel" : ""}`}><input type="radio" name="asr-ritmo" checked={ritmo === "normal"} onChange={() => setRitmo("normal")} />
              <span>Normal<small>Más rápido; para redes sin equipos frágiles.</small></span></label>
          </div>
        </fieldset>
        <fieldset className="asr-campo">
          <legend className="asr-etq">Puertos</legend>
          <div className="asr-opciones">
            <label className={`asr-opcion${lista === null ? " sel" : ""}`}><input type="radio" name="asr-puertos" checked={lista === null} onChange={() => setLista(null)} />
              <span>Los 1000 más comunes<small>Como «mdr escanear».</small></span></label>
            <label className={`asr-opcion${lista !== null ? " sel" : ""}`}><input type="radio" name="asr-puertos" checked={lista !== null} onChange={() => setLista("22,80,443")} />
              <span>Lista propia<small>Números separados por comas.</small></span></label>
          </div>
          {lista !== null && (
            <input aria-label="Lista de puertos" className={`asr-input asr-mono${errorPuertos ? " asr-falta" : ""}`} value={lista} onChange={(e) => setLista(e.target.value)} />
          )}
          {errorPuertos && <p className="asr-error">{errorPuertos}</p>}
        </fieldset>
      </section>
      <div className="asr-col">
        <section className="asr-aviso" aria-labelledby="asr-antes">
          <h2 id="asr-antes">Antes de escanear</h2>
          <ul>
            <li>Escanear la red del cliente exige su <b>autorización por escrito</b>.</li>
            <li>El escaneo puede generar alertas en el SIEM del cliente si vigila la red. Avísale antes.</li>
            <li>Nada de lo que se encuentre se aplica solo: todo pasa por tu revisión.</li>
          </ul>
          <label className="asr-check"><input type="checkbox" checked={autorizado} onChange={(e) => setAutorizado(e.target.checked)} />
            Tengo la autorización por escrito del cliente para escanear estos rangos</label>
        </section>
        <section className="asr-tarjeta" aria-labelledby="asr-hara">
          <h2 id="asr-hara">Qué hará</h2>
          <ol className="asr-que">
            <li><b>Quién hay:</b> un barrido de los rangos.</li>
            <li><b>Qué ofrece cada uno:</b> sus puertos abiertos (y la postura que el motor necesita).</li>
            <li><b>Por dónde se llega:</b> un traceroute a cada equipo y hacia fuera.</li>
            <li><b>Quién es quién:</b> la huella SSH de cada equipo, para reconocer las interfaces de un mismo cortafuegos.</li>
          </ol>
          {equiposPrevios > 0 && (
            <label className="asr-check">
              <input type="checkbox" checked={fusionar} onChange={(e) => setFusionar(e.target.checked)} />
              Añadir al escaneo actual (conserva los {equiposPrevios} equipos ya descubiertos)
            </label>
          )}
          <div className="asr-fila">
            <button type="button" className="asr-primario" disabled={!listo} onClick={escanear}>
              {fusionar ? "Escanear y añadir" : "Escanear"}
            </button>
            <span className="asr-ayuda">Tarda unos minutos a ritmo suave.</span>
          </div>
          {est.escaneando && <p className="asr-estado" role="status">Escaneando… la página se actualiza sola al terminar.</p>}
          {(fallo || est.error_escaneo) && <p className="asr-error" role="alert">{fallo ?? `El último escaneo falló: ${est.error_escaneo}`}</p>}
          {est.descubrimiento && (
            <p className="asr-ayuda">Último escaneo: {new Date(est.descubrimiento.fecha).toLocaleString("es")} por {est.descubrimiento.operador ?? "—"}.</p>
          )}
        </section>
      </div>
    </div>
  )
}

type Rechazos = Record<string, Record<string, string>>

// Avisos que se ven mientras se revisa (no solo al validar): se corrigen en esta misma tabla.
const enRevisar = (x: string) => x.includes("alerta del SIEM") || x.startsWith("sin interfaz de datos")

function Revisar({ borrador, nombres, propuesta, falloPropuesta, rechazos, onCambio }: {
  borrador: BorradorRed; nombres: string[]; propuesta: PropuestaRed | null; falloPropuesta: string | null
  rechazos: Rechazos
  onCambio: (ip: string, campo: keyof EquipoBorrador, valor: unknown) => void
}) {
  const ips = Object.keys(borrador.equipos).sort(porIp)
  const nombreDe = (ip: string) => borrador.equipos[ip]?.nombre || ip
  const cortafuegos = ips.filter((ip) => borrador.equipos[ip].papel === "cortafuegos" && borrador.equipos[ip].incluido)
  const malo = (ip: string, campo: string) => rechazos[ip]?.[campo]
  // «Depende de»: se elige entre los equipos escaneados (se guarda su IP; el perfil exportado lleva su nombre).
  // Cada dependencia, una etiqueta con el nombre en el SIEM o, si aún no lo tiene, la IP. Las antiguas, escritas
  // por nombre, se enseñan tal cual.
  const etiquetaDep = (d: string) => (borrador.equipos[d] ? nombreDe(d) : d)
  const dependeDe = (ip: string, e: EquipoBorrador) => {
    const candidatos = ips.filter((o) => o !== ip && !e.depende_de.includes(o)
      && borrador.equipos[o].incluido && borrador.equipos[o].papel !== "cortafuegos")
    return (
      <div className="asr-deps">
        {e.depende_de.map((d) => (
          <span key={d} className="asr-chip">{etiquetaDep(d)}
            <button type="button" aria-label={`Quitar la dependencia ${etiquetaDep(d)} de ${ip}`}
              onClick={() => onCambio(ip, "depende_de", e.depende_de.filter((x) => x !== d))}>×</button>
          </span>
        ))}
        {candidatos.length > 0 && (
          <select className="asr-input asr-dep" aria-label={`Añadir dependencia de ${ip}`} value=""
            onChange={(x) => { if (x.target.value) onCambio(ip, "depende_de", [...e.depende_de, x.target.value]) }}>
            <option value="">+ añadir…</option>
            {candidatos.map((o) => <option key={o} value={o}>{nombreDe(o)}</option>)}
          </select>
        )}
      </div>
    )
  }
  // «Llega por»: el cortafuegos por el que se sale desde el equipo (el técnico lo indica si el traceroute no lo vio).
  const llegaPor = (ip: string, e: EquipoBorrador) => {
    const opciones = cortafuegos.filter((f) => f !== ip)
    if (e.gateway && !opciones.includes(e.gateway)) opciones.push(e.gateway)
    return (
      <>
        <select className={`asr-input${e.sin_camino && !e.gateway ? " asr-falta" : ""}`} aria-label={`Llega por (${ip})`}
          value={e.gateway ?? ""} onChange={(x) => onCambio(ip, "gateway", x.target.value || null)}>
          <option value="">{e.papel === "cortafuegos" ? "— (borde)" : "directo"}</option>
          {opciones.map((f) => <option key={f} value={f}>{nombreDe(f)}</option>)}
        </select>
        {e.sin_camino && !e.gateway && <span className="asr-nota asr-ojo">sin camino: indica su cortafuegos</span>}
        {e.deducido && <span className="asr-nota">deducido: confírmalo</span>}
      </>
    )
  }
  return (
    <>
      <section className="asr-tarjeta" aria-labelledby="asr-equipos">
        <h2 id="asr-equipos">Equipos encontrados</h2>
        <p className="asr-ayuda">El nombre debe ser el que el equipo trae en las alertas del SIEM: es el que el MDR usará para reconocerlo.
          Las sugerencias son nombres que las alertas ya han traído y el perfil aún no conoce.</p>
        <datalist id="nombres-siem">{nombres.map((n) => <option key={n} value={n} />)}</datalist>
        <div className="asr-caja-tabla">
          <table className="asr-tabla">
            <thead><tr><th>Incluir</th><th>Nombre en el SIEM</th><th>IP</th><th>Interfaz</th><th>Servicios</th><th>Llega por</th><th>Zona</th><th>Papel</th><th>Criticidad</th><th>No tocar</th><th>Depende de</th></tr></thead>
            <tbody>
              {ips.map((ip) => {
                const e = borrador.equipos[ip]
                const fw = e.papel === "cortafuegos"
                return (
                  <tr key={ip} className={e.incluido ? "" : "asr-descartado"}>
                    <td><input type="checkbox" aria-label={`Incluir ${ip}`} checked={e.incluido} onChange={(x) => onCambio(ip, "incluido", x.target.checked)} /></td>
                    <td>
                      <input className={`asr-input asr-nombre${(e.incluido && !e.nombre) || malo(ip, "nombre") ? " asr-falta" : ""}`} list="nombres-siem"
                        aria-label={`Nombre en el SIEM de ${ip}`} placeholder="escribe el nombre" value={e.nombre}
                        aria-invalid={malo(ip, "nombre") ? true : undefined} title={malo(ip, "nombre")}
                        onChange={(x) => onCambio(ip, "nombre", x.target.value)} />
                      {e.interfaces.length > 0 && <span className="asr-nota">también {e.interfaces.join(", ")}</span>}
                    </td>
                    <td className="asr-mono">{ip}</td>
                    <td>{fw ? "—" : <input className={`asr-input asr-iface${malo(ip, "interfaz") ? " asr-falta" : ""}`} aria-label={`Interfaz de ${ip}`}
                      placeholder="eth0" aria-invalid={malo(ip, "interfaz") ? true : undefined} title={malo(ip, "interfaz")}
                      value={e.interfaz ?? ""} onChange={(x) => onCambio(ip, "interfaz", x.target.value)} />}</td>
                    <td><span className="asr-serv">{e.servicios.length ? e.servicios.map((p) => <span key={p} className="asr-p">{p}</span>) : <span className="asr-nota">ninguno</span>}</span></td>
                    <td>{llegaPor(ip, e)}</td>
                    <td>{fw ? "—" : <input className={`asr-input asr-zona${malo(ip, "zona") ? " asr-falta" : ""}`} aria-label={`Zona de ${ip}`}
                      aria-invalid={malo(ip, "zona") ? true : undefined} title={malo(ip, "zona")}
                      value={e.zona ?? ""} onChange={(x) => onCambio(ip, "zona", x.target.value)} />}</td>
                    <td><select className="asr-input" aria-label={`Papel de ${ip}`} value={e.papel} onChange={(x) => onCambio(ip, "papel", x.target.value)}>
                      {PAPELES.map(([v, t]) => <option key={v} value={v}>{t}</option>)}</select></td>
                    <td><select className="asr-input" aria-label={`Criticidad de ${ip}`} value={e.criticidad} onChange={(x) => onCambio(ip, "criticidad", x.target.value)}>
                      {CRITICIDADES.map(([v, t]) => <option key={v} value={v}>{t}</option>)}</select></td>
                    <td>{fw ? "—" : <input type="checkbox" aria-label={`No tocar ${ip} directamente`} checked={e.no_tocar} onChange={(x) => onCambio(ip, "no_tocar", x.target.checked)} />}</td>
                    <td>{fw ? "—" : dependeDe(ip, e)}</td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>
      </section>
      <div className="asr-dos">
        <section className="asr-tarjeta" aria-labelledby="asr-mapa">
          <h2 id="asr-mapa">Así queda el mapa</h2>
          {propuesta ? <MapaRed red={propuesta.red} seleccionado={null} onSeleccionar={() => {}} dependencias ataques={false} cascada={false} />
            : falloPropuesta ? <p className="asr-error">No se pudo preparar la propuesta: {falloPropuesta}</p>
            : <p className="asr-ayuda">Dibujando…</p>}
        </section>
        <section className="asr-tarjeta" aria-labelledby="asr-falta">
          <h2 id="asr-falta">Falta para exportar</h2>
          {!propuesta ? (falloPropuesta ? <p className="asr-error">No se pudo preparar la propuesta: {falloPropuesta}</p>
            : <p className="asr-ayuda">Comprobando…</p>)
            : propuesta.validacion.errores.length === 0 ? <p className="asr-ok">Nada: puedes validar y exportar.</p>
            : <ul className="asr-lista">{propuesta.validacion.errores.map((x) => <li key={x}>{x}</li>)}</ul>}
          {/* el nombre que el SIEM no conoce se ve mientras se escribe, no solo al validar (24/11: «web-packing») */}
          {/* y los equipos sin interfaz de datos (24/11: el DoS no se podía contener) */}
          {propuesta && propuesta.validacion.avisos.some(enRevisar) && (
            <ul className="asr-lista asr-avisos">{propuesta.validacion.avisos.filter(enRevisar).map((x) => <li key={x}>{x}</li>)}</ul>
          )}
        </section>
      </div>
    </>
  )
}

function Exportar({ propuesta, falloPropuesta, instalacion }: {
  propuesta: PropuestaRed | null; falloPropuesta: string | null; instalacion?: AsistenteEstado["instalacion"]
}) {
  const [vista, setVista] = useState<"perfil" | "postura" | "politica">("perfil")
  if (!propuesta) return falloPropuesta
    ? <p className="asr-error" role="alert">No se pudo preparar la propuesta: {falloPropuesta}</p>
    : <p className="asr-ayuda">Comprobando la propuesta…</p>
  const { errores, avisos } = propuesta.validacion
  const bloqueado = errores.length > 0
  const ficheros: [typeof vista, string, string, string][] = [
    ["perfil", "perfil.yml", propuesta.perfil_yaml, "application/x-yaml"],
    ["postura", "postura.json", propuesta.postura_json, "application/json"],
    ["politica", "politica.yml", propuesta.politica_yaml, "application/x-yaml"],
  ]
  return (
    <div className="asr-dos">
      <div className="asr-col">
        <section className="asr-tarjeta" aria-labelledby="asr-val">
          <h2 id="asr-val">Validación</h2>
          <p className={bloqueado ? "asr-error" : "asr-ok"}>{bloqueado ? `${errores.length} error(es): corrígelos en «Revisar»` : `Sin errores · ${avisos.length} aviso(s)`}</p>
          {errores.length > 0 && <ul className="asr-lista">{errores.map((x) => <li key={x}>{x}</li>)}</ul>}
          {avisos.length > 0 && <ul className="asr-lista asr-avisos">{avisos.map((x) => <li key={x}>{x}</li>)}</ul>}
        </section>
        <section className="asr-tarjeta" aria-labelledby="asr-desc">
          <h2 id="asr-desc">Descargar</h2>
          <div className="asr-fila">
            {ficheros.map(([, nombre, texto, tipo]) => (
              <button key={nombre} type="button" className="asr-sec" disabled={bloqueado} onClick={() => descargar(nombre, texto, tipo)}>Descargar {nombre}</button>
            ))}
          </div>
          <p className="asr-ayuda">politica.yml es una propuesta: el MDR como administrador y todo esperando a un analista, pendiente de que la apruebe Seguridad.</p>
        </section>
        <section className="asr-tarjeta" aria-labelledby="asr-sig">
          <h2 id="asr-sig">Siguientes pasos</h2>
          <ol className="asr-que">
            <li>Revisa los ficheros y pásalos por el control de cambios del cliente.</li>
            <li>Compruébalo: <code>sudo mdr validar-perfil perfil.yml</code></li>
            {instalacion ? (
              <li>Instálalos donde los lee este MDR y reinícialo:
                <ul className="asr-lista">
                  <li><code>perfil.yml</code> → <code>{instalacion.perfil}</code></li>
                  <li><code>postura.json</code> → <code>{instalacion.postura}</code></li>
                  <li><code>politica.yml</code> → <code>{instalacion.politica}</code> (cuando la apruebe Seguridad)</li>
                </ul>
              </li>
            ) : <li>Instálalos (<code>/etc/mdr/perfil.yml</code>, <code>/var/lib/mdr/postura.json</code>, y la política cuando la apruebe Seguridad) y reinicia el servicio.</li>}
            <li>En Conectividad, da de alta cada equipo: paquete de alta, huella SSH y prueba.</li>
          </ol>
        </section>
        <p className="asr-regla">La consola <b>no escribe el perfil vivo</b>: cambiar la red cambia dónde y cómo contiene el MDR, así que lo aplica el técnico.</p>
      </div>
      <section className="asr-tarjeta" aria-labelledby="asr-prev">
        <h2 id="asr-prev">Vista previa</h2>
        <div role="tablist" aria-label="Ficheros" className="asr-pestanas">
          {ficheros.map(([id, nombre]) => (
            <button key={id} type="button" role="tab" aria-selected={vista === id} className={vista === id ? "on" : ""} onClick={() => setVista(id)}>{nombre}</button>
          ))}
        </div>
        <pre className="asr-pre">{ficheros.find(([id]) => id === vista)![2]}</pre>
      </section>
    </div>
  )
}

const EJEMPLOS_PROMPT_PERFIL: [string, string][] = [
  ["Core crítico", "Pon core-db y hsm con criticidad crítica en la zona Core."],
  ["Dependencias", "web-banking y api-movil dependen de middleware; middleware depende de core-db y hsm."],
  ["DMZ alta + no tocar", "Pon web-banking en zona DMZ con criticidad alta y marca atm como no tocar."],
  ["Equipo frágil", "Marca taquilla como equipo frágil en zona SOC con criticidad media."],
]

function formatoValorPerfil(v: unknown): string {
  if (Array.isArray(v)) return v.length ? v.join(", ") : "—"
  if (typeof v === "boolean") return v ? "sí" : "no"
  if (v == null || v === "") return "—"
  return String(v)
}

function AsistentePromptPerfil({ hayBorrador, onAplicar, onCerrar }: {
  hayBorrador: boolean
  onAplicar: (cambios: Record<string, Record<string, unknown>>, desdePerfil: boolean) => Promise<void>
  onCerrar: () => void
}) {
  const [texto, setTexto] = useState("")
  const [usarLlm, setUsarLlm] = useState(true)
  const [cargando, setCargando] = useState(false)
  const [aplicando, setAplicando] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [prop, setProp] = useState<PropuestaPromptPerfil | null>(null)

  async function interpretar() {
    if (!texto.trim()) return
    setCargando(true); setError(null)
    const r = await interpretarPromptPerfil(texto.trim(), usarLlm)
    setCargando(false)
    if (r.status !== 200) {
      setError(String(r.datos.error ?? "No se pudo interpretar la instrucción."))
      return
    }
    setProp(r.datos as unknown as PropuestaPromptPerfil)
  }

  async function aplicar() {
    if (!prop || !Object.keys(prop.cambios).length) return
    setAplicando(true); setError(null)
    try {
      await onAplicar(prop.cambios, prop.desde_perfil_activo || !hayBorrador)
      setProp(null); setTexto("")
    } catch (e) {
      setError(e instanceof Error ? e.message : "No se pudieron aplicar los cambios al borrador.")
    } finally {
      setAplicando(false)
    }
  }

  return (
    <section aria-label="Asistente por prompt de perfil de red" className="asr-tarjeta space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 className="m-0">Asistente por prompt · Perfil de red (perfil.yml)</h2>
          <p className="asr-ayuda">
            Describe zonas, criticidades, dependencias en cascada o equipos «no tocar». {hayBorrador
              ? "Trabaja sobre el borrador actual sin escribir el perfil vivo. Consejo: rellena antes los nombres SIEM de la tabla (o indica las IPs en el prompt) para un mapeo exacto."
              : "Aunque no haya escaneo previo, puede partir de tu perfil.yml activo para proponer un borrador revisable."}
          </p>
        </div>
        <button type="button" className="asr-sec" onClick={onCerrar}>Ocultar asistente</button>
      </div>
      <div className="flex flex-wrap items-center gap-1.5 text-xs">
        <span className="text-muted-foreground">Ejemplos:</span>
        {EJEMPLOS_PROMPT_PERFIL.map(([etq, ej]) => (
          <button key={etq} type="button" onClick={() => setTexto(ej)}
            className="cursor-pointer rounded-md border border-border bg-muted/50 px-2 py-1 text-xs hover:bg-muted">
            {etq}
          </button>
        ))}
      </div>
      <div className="space-y-2">
        <label htmlFor="asr-prompt-txt" className="asr-oculto">Describe cambios para el perfil de red</label>
        <textarea
          id="asr-prompt-txt"
          rows={3}
          value={texto}
          onChange={(e) => setTexto(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter" && !e.shiftKey && !e.nativeEvent.isComposing) {
              e.preventDefault()
              if (!cargando && texto.trim()) void interpretar()
            }
          }}
          placeholder="Ej.: Pon core-db y hsm con criticidad crítica en zona Core; web-banking depende de middleware."
          className="w-full rounded-md border border-border bg-background px-3 py-2 text-sm outline-none focus:border-ring"
        />
        <div className="flex flex-wrap items-center justify-between gap-2">
          <label className="flex items-center gap-2 text-xs text-muted-foreground">
            <input type="checkbox" checked={usarLlm} onChange={(e) => setUsarLlm(e.target.checked)} />
            Usar modelo LLM (prioritario; si no responde, pasa al modo determinista)
          </label>
          <button type="button" className="asr-primario" disabled={cargando || !texto.trim()} onClick={() => { void interpretar() }}>
            {cargando ? "Interpretando…" : "Interpretar y proponer"}
          </button>
        </div>
      </div>
      {error && <p role="alert" className="asr-error">{error}</p>}
      {prop && (
        <div className="space-y-3 rounded-md border border-border bg-muted/30 p-3 text-sm">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="font-medium">{prop.resumen}</span>
            <div className="flex items-center gap-1.5">
              {prop.desde_perfil_activo && (
                <span className="rounded bg-muted px-2 py-0.5 text-xs text-muted-foreground">perfil.yml activo</span>
              )}
              <span className="rounded bg-muted px-2 py-0.5 font-mono text-xs text-muted-foreground">
                {prop.origen === "llm" ? (prop.modelo ?? "LLM") : prop.origen === "determinista_fallback" ? "Respaldo determinista" : "Determinista"}
              </span>
            </div>
          </div>
          {prop.advertencias.length > 0 && (
            <ul role="status" className="space-y-1 rounded border border-aviso/40 bg-aviso/10 px-3 py-2 text-xs text-aviso">
              {prop.advertencias.map((a, i) => <li key={i}>• {a}</li>)}
            </ul>
          )}
          {prop.resumen_cambios.length > 0 && (
            <div className="space-y-1.5">
              <div className="text-xs font-medium text-muted-foreground">Cambios propuestos ({prop.resumen_cambios.length})</div>
              <ul className="space-y-1 text-xs">
                {prop.resumen_cambios.map((c, idx) => (
                  <li key={`${c.ip}:${c.campo}:${idx}`} className="flex flex-wrap items-center justify-between gap-2 rounded border border-border bg-card px-2.5 py-1.5">
                    <span><b>{c.nombre}</b> <span className="asr-mono text-muted-foreground">({c.ip})</span> · <span className="font-mono">{c.campo}</span></span>
                    <span className="font-mono">{formatoValorPerfil(c.antes)} → <b>{formatoValorPerfil(c.despues)}</b></span>
                  </li>
                ))}
              </ul>
            </div>
          )}
          <div className="text-xs">
            {prop.validacion.errores.length === 0
              ? <span className="asr-ok">Validación: sin errores · {prop.validacion.avisos.length} aviso(s)</span>
              : <span className="asr-error">Validación: {prop.validacion.errores.length} error(es) ({prop.validacion.errores.join(" · ")})</span>}
          </div>
          {prop.perfil_yaml && (
            <details className="text-xs">
              <summary className="cursor-pointer font-medium text-muted-foreground">Vista previa de perfil.yml propuesto</summary>
              <pre className="asr-pre mt-2 max-h-52 overflow-auto">{prop.perfil_yaml}</pre>
            </details>
          )}
          <div className="flex flex-wrap justify-end gap-2">
            <button type="button" className="asr-sec" onClick={() => setProp(null)}>Descartar</button>
            {prop.perfil_yaml && (
              <button type="button" className="asr-sec" disabled={prop.validacion.errores.length > 0}
                onClick={() => descargar("perfil.yml", prop.perfil_yaml, "application/x-yaml")}>
                Descargar perfil.yml
              </button>
            )}
            {Object.keys(prop.cambios).length > 0 && (
              <button type="button" className="asr-primario" disabled={aplicando} onClick={() => { void aplicar() }}>
                {aplicando ? "Aplicando…" : "Aplicar al borrador"}
              </button>
            )}
          </div>
        </div>
      )}
    </section>
  )
}

export function AsistenteRed() {
  const t = useSondeo(getAsistente, 3000)
  // El fallo del último escaneo viaja como `error_escaneo`: aquí `error` es solo el del sondeo.
  const est: AsistenteEstado | undefined = t && !("error" in t) ? t : (t as FalloCon<AsistenteEstado> | undefined)?.datos
  const falloSondeo = t && "error" in t ? (t as Fallo).error : null
  const [paso, setPaso] = useState<Paso | null>(null)
  const [local, setLocal] = useState<BorradorRed | null>(null)
  const [propuesta, setPropuesta] = useState<PropuestaRed | null>(null)
  const [falloPropuesta, setFalloPropuesta] = useState<string | null>(null)
  const [fallo, setFallo] = useState<string | null>(null)
  const [rechazos, setRechazos] = useState<Rechazos>({})
  const [guardados, setGuardados] = useState(0)
  const [verPrompt, setVerPrompt] = useState(false)
  const pendiente = useRef<Record<string, Partial<EquipoBorrador>>>({})
  const reloj = useRef<ReturnType<typeof setTimeout> | null>(null)

  const remoto = est?.borrador ?? null
  const borrador = local && remoto && local.basado_en === remoto.basado_en ? local : remoto
  // La propuesta la calcula el servidor con SU borrador: se pide cuando ese cambia (sondeo) o justo después de
  // guardar, nunca con cada pulsación (el servidor aún no tendría el cambio).
  const claveRemota = useMemo(() => JSON.stringify(remoto), [remoto])
  const actual: Paso = paso ?? (borrador ? 2 : 1)

  useEffect(() => {
    if (!borrador) return
    let vivo = true
    getPropuestaRed().then((r) => {
      if (!vivo) return
      if ("error" in r) { setPropuesta(null); setFalloPropuesta(r.error) }
      else { setPropuesta(r); setFalloPropuesta(null) }
    })
    return () => { vivo = false }
  }, [claveRemota, guardados])  // eslint-disable-line react-hooks/exhaustive-deps

  // Envía lo pendiente YA. Lo rechazado se queda en la tabla con lo escrito y marcado (no se finge guardado);
  // un fallo de red devuelve lo enviado a la cola para el siguiente envío.
  const enviar = async () => {
    if (reloj.current) { clearTimeout(reloj.current); reloj.current = null }
    const cambios = pendiente.current
    if (!Object.keys(cambios).length) return
    pendiente.current = {}
    try {
      const { borrador: guardado, rechazados } = await guardarBorrador(cambios)
      setLocal(conRechazos(guardado, cambios, rechazados))
      setRechazos((prev) => juntarRechazos(prev, cambios, rechazados))
      setFallo(rechazados.length ? `No se guardó: ${rechazados.map((r) => r.error).join(" · ")}` : null)
      setGuardados((n) => n + 1)
    } catch (e) {
      const nuevos = pendiente.current
      pendiente.current = { ...cambios }
      for (const [ip, c] of Object.entries(nuevos)) pendiente.current[ip] = { ...(pendiente.current[ip] ?? {}), ...c }
      setFallo(`No se guardó (se reintentará con el siguiente cambio): ${(e as Error).message}`)
    }
  }
  const enviarRef = useRef(enviar)
  enviarRef.current = enviar
  // Al salir de la vista, lo pendiente se envía (antes se cancelaba y el último cambio se perdía).
  useEffect(() => () => { void enviarRef.current() }, [])

  if (!est) return falloSondeo
    ? <p className="asr-error" role="alert">No se pudo cargar el asistente ({falloSondeo}). Se reintenta solo.</p>
    : <p className="asr-ayuda">Cargando el asistente…</p>

  const cambiar = (ip: string, campo: keyof EquipoBorrador, valor: unknown) => {
    if (!borrador) return
    const nuevo = { ...borrador, equipos: { ...borrador.equipos, [ip]: { ...borrador.equipos[ip], [campo]: valor } } }
    setLocal(nuevo)
    pendiente.current = { ...pendiente.current, [ip]: { ...(pendiente.current[ip] ?? {}), [campo]: valor } }
    if (reloj.current) clearTimeout(reloj.current)
    reloj.current = setTimeout(() => { void enviar() }, RETARDO_MS)
  }
  const irA = async (n: Paso) => {
    await enviar()                     // la propuesta del paso 3 sale de lo guardado: primero se guarda
    setPaso(n)
  }

  const pasos: [Paso, string][] = [[1, "Escanear"], [2, "Revisar lo encontrado"], [3, "Validar y exportar"]]
  return (
    <div className="asr">
      {/* el título ya está en la barra superior, como en las demás vistas */}
      <header className="asr-cab flex flex-wrap items-center justify-between gap-2">
        <p>Describe una red nueva a partir de un escaneo. Propone el perfil para que lo revises; no lo aplica.</p>
        <button type="button" className="asr-sec" onClick={() => setVerPrompt((v) => !v)}>
          {verPrompt ? "Cerrar prompt" : "Con prompt"}
        </button>
      </header>
      {verPrompt && (
        <AsistentePromptPerfil
          hayBorrador={!!borrador}
          onCerrar={() => setVerPrompt(false)}
          onAplicar={async (cambios, desdePerfil) => {
            if (desdePerfil) {
              const r = await guardarBorradorDesdePerfil(cambios)
              if (r.status !== 200) throw new Error(String(r.datos.error ?? "No se pudo guardar el borrador."))
              const b = r.datos.borrador as BorradorRed
              const rech = (r.datos.rechazados as CampoRechazado[] | undefined) ?? []
              setLocal(conRechazos(b, cambios as Record<string, Partial<EquipoBorrador>>, rech))
              setRechazos((prev) => juntarRechazos(prev, cambios as Record<string, Partial<EquipoBorrador>>, rech))
              setFallo(rech.length ? `No se guardó: ${rech.map((x) => x.error).join(" · ")}` : null)
              setGuardados((n) => n + 1)
              setPaso(2)
              return
            }
            const { borrador: guardado, rechazados: rech } = await guardarBorrador(cambios as Record<string, Partial<EquipoBorrador>>)
            setLocal(conRechazos(guardado, cambios as Record<string, Partial<EquipoBorrador>>, rech))
            setRechazos((prev) => juntarRechazos(prev, cambios as Record<string, Partial<EquipoBorrador>>, rech))
            setFallo(rech.length ? `No se guardó: ${rech.map((x) => x.error).join(" · ")}` : null)
            setGuardados((n) => n + 1)
            setPaso(2)
          }}
        />
      )}
      <div role="tablist" aria-label="Pasos del asistente" className="asr-pasos">
        {pasos.map(([n, nombre]) => (
          <button key={n} type="button" role="tab" aria-selected={actual === n} className={actual === n ? "on" : ""}
            disabled={n > 1 && !borrador} onClick={() => { void irA(n) }}><b>{n}</b>{nombre}</button>
        ))}
      </div>
      {est.aviso_lectura && <p className="asr-error" role="alert">{est.aviso_lectura}</p>}
      {falloSondeo && <p className="asr-ayuda">Sin conexión con el MDR ({falloSondeo}): enseña lo último recibido.</p>}
      {est.escaneando && actual !== 1 && (
        <p className="asr-estado" role="status">Hay un escaneo en marcha: al terminar se rehace el borrador y se conserva lo
          que hayas escrito para los equipos que sigan en la red.</p>
      )}
      {fallo && <p className="asr-error" role="alert">{fallo}</p>}
      {actual === 1 && <Escanear est={est} />}
      {actual === 2 && borrador && <Revisar borrador={borrador} nombres={est.nombres_siem} propuesta={propuesta}
        falloPropuesta={falloPropuesta} rechazos={rechazos} onCambio={cambiar} />}
      {actual === 3 && <Exportar propuesta={propuesta} falloPropuesta={falloPropuesta} instalacion={est.instalacion} />}
    </div>
  )
}
