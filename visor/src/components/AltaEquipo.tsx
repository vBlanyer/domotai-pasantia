import { useEffect, useState } from "react"
import { Sparkles } from "lucide-react"
import {
  guardarInventario, getPaquete, leerClaveHost, aceptarClaveHost, darDeAlta, probarConexion,
  interpretarPromptConectividad,
  type Conectividad as Datos, type EquipoConectividad, type FormatoPaquete, type PropuestaPrompt,
  type PruebaConexion,
} from "@/api"
import { useToast } from "@/components/ui/use-toast"
import { cn } from "@/lib/utils"
import { Boton, Capa, Pasos } from "./ConectividadUi"

// Asistente «Añadir equipo» (y «Papel y reglas» de un equipo existente). El MDR nunca ve una credencial
// de administrador: genera el paquete de alta del equipo, el administrador del cliente lo ejecuta, y la
// plataforma fija la clave del host (comparando la huella que imprimió el propio equipo) y prueba.

type Paso = 1 | 2 | 3 | 4
const NOMBRE = /^[a-z0-9][a-z0-9-]{1,30}$/
const IPV4 = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/
const lista = (t: string) => t.split(/[\s,]+/).map((x) => x.trim()).filter(Boolean)
const campo = "h-8 w-full rounded-[7px] border border-border bg-card px-2.5 text-[13px] outline-none focus:border-ring"

const BACKENDS_DEFECTO = [
  { id: "linux_iptables", nombre: "Linux · iptables", descripcion: "Cortafuegos clásico con iptables y service.", init_requerido: false },
  { id: "linux_nftables", nombre: "Linux · nftables", descripcion: "Cortafuegos moderno con sets idempotentes en tabla inet mdr y systemctl.", init_requerido: true },
  { id: "linux_ufw", nombre: "Linux · UFW (Ubuntu)", descripcion: "Servidores Ubuntu/Debian administrados con UFW y systemctl.", init_requerido: false },
  { id: "linux_firewalld", nombre: "Linux · firewalld (RHEL/Rocky)", descripcion: "Servidores RHEL, Rocky y AlmaLinux con firewall-cmd y systemctl.", init_requerido: false },
  { id: "openwrt_nft", nombre: "OpenWrt · nftables (fw4)", descripcion: "Routers y gateways OpenWrt basados en nftables.", init_requerido: true },
]

const EJEMPLOS_PROMPT = [
  {
    etiqueta: "Ubuntu · UFW web",
    texto: "Servidor web Ubuntu con UFW: permite bloquear IPs atacantes, cortar conexiones y parar nginx; no bloquear puertos 80 ni 443 ni tocar cuentas; siempre con aprobación humana.",
  },
  {
    etiqueta: "Debian · nftables BD",
    texto: "Servidor de base de datos Debian 12 con nftables: solo permitir observación y bloquear IPs atacantes; nunca parar servicios ni bloquear puerto 5432; solo con analista.",
  },
  {
    etiqueta: "Borde · iptables",
    texto: "Cortafuegos perimetral con iptables: permite bloquear IPs en tránsito, bloquear destinos C2 y aislar nodos comprometidos; nunca parar servicios.",
  },
]

const ETIQUETA_POSTURA: Record<string, string> = {
  heredar: "Heredar de la zona / política base",
  con_analista: "Solo con aprobación de analista (humano_siempre)",
  si_hay_certeza: "Automática si hay certeza (respetando frenos duros)",
}

function Etiqueta({ id, texto, ayuda, children }: { id: string; texto: string; ayuda?: string; children: React.ReactNode }) {
  return (
    <div className="flex flex-col gap-1 text-[12.5px]">
      <label htmlFor={id} className="font-medium">{texto}</label>
      {children}
      {ayuda && <span className="text-[11.5px] text-muted-foreground">{ayuda}</span>}
    </div>
  )
}

export function AltaEquipo({ d, equipo, pasoInicial, abrirPrompt, onCerrar, onCambio }: {
  d: Datos; equipo?: EquipoConectividad | null; pasoInicial?: Paso; abrirPrompt?: boolean
  onCerrar: () => void; onCambio: () => void
}) {
  const toast = useToast()
  // Un equipo del perfil sin huella fijada (p. ej. exportado por el asistente de red): su alta, sin inventario
  // (ya está en el perfil): papel → paquete → huella y prueba.
  const primeraVez = !!equipo && equipo.alta !== "pendiente" && !equipo.huella_fijada && !equipo.protegido
  const existente = !!equipo && equipo.alta !== "pendiente" && !primeraVez   // solo su papel y reglas
  const nuevo = !equipo || equipo.alta === "pendiente"
  const papeles = d.papeles ?? []
  const backends = d.backends?.length ? d.backends : BACKENDS_DEFECTO
  const acciones = d.acciones ?? []
  const [paso, setPaso] = useState<Paso>(pasoInicial ?? (existente || primeraVez ? 2 : 1))
  const [nombre, setNombre] = useState(equipo?.nombre ?? "")
  const [ip, setIp] = useState(equipo?.ip ?? "")
  const [zona, setZona] = useState(equipo?.zona ?? d.zonas?.[0] ?? "")
  const [funcion, setFuncion] = useState(equipo?.funcion ?? "")
  const [criticidad, setCriticidad] = useState(equipo?.criticidad ?? "media")
  const [depende, setDepende] = useState<string[]>(equipo?.depende_de ?? [])
  const [interfaz, setInterfaz] = useState(equipo?.interfaz ?? "")
  const [papel, setPapel] = useState(equipo?.papel ?? "servidor")
  const [backend, setBackend] = useState(equipo?.backend ?? "linux_iptables")
  const [elegidas, setElegidas] = useState<Set<string>>(() => new Set(equipo?.acciones ?? papeles.find((p) => p.id === (equipo?.papel ?? "servidor"))?.acciones ?? []))
  const [servicios, setServicios] = useState((equipo?.servicios ?? []).join(", "))
  const [cuentas, setCuentas] = useState((equipo?.cuentas ?? []).join(", "))
  const [cualquiera, setCualquiera] = useState(!!equipo?.cuentas_cualquiera)
  const [formato, setFormato] = useState<FormatoPaquete>("script")
  const [paquete, setPaquete] = useState<{ nombre: string; contenido: string } | null>(null)
  const [host, setHost] = useState<{ presentada?: string | null; fijada?: string | null; tipo?: string | null } | null>(null)
  const [coincide, setCoincide] = useState(false)
  const [prueba, setPrueba] = useState<PruebaConexion | null>(null)
  const [ocupado, setOcupado] = useState(false)
  const [error, setError] = useState<string | null>(null)

  // Asistente por prompt (lenguaje natural -> propuesta validada)
  const [verPrompt, setVerPrompt] = useState(!!abrirPrompt)
  const [textoPrompt, setTextoPrompt] = useState("")
  const [usarLlm, setUsarLlm] = useState(true)
  const [interpretando, setInterpretando] = useState(false)
  const [propuesta, setPropuesta] = useState<PropuestaPrompt | null>(null)
  const [promptHashAplicado, setPromptHashAplicado] = useState<string | null>(null)
  const [posturaAplicada, setPosturaAplicada] = useState<string | null>(null)
  const [aplicarPolitica, setAplicarPolitica] = useState(false)

  // el paquete se pide al entrar en el paso 3 o al cambiar de formato (respuesta asíncrona del daemon)
  useEffect(() => {
    if (paso !== 3 || !nombre) return
    let vivo = true
    getPaquete(nombre, formato).then((r) => {
      if (!vivo) return
      if ("error" in r) setError(`No se pudo generar el paquete (${r.error})`)
      else setPaquete({ nombre: r.nombre, contenido: r.contenido })
    })
    return () => { vivo = false }
  }, [paso, formato, nombre])

  const elegirPapel = (id: string) => { setPapel(id); setElegidas(new Set(papeles.find((p) => p.id === id)?.acciones ?? [])) }
  const alternar = (id: string) => setElegidas((s) => { const n = new Set(s); if (n.has(id)) n.delete(id); else n.add(id); return n })
  const paso1Ok = NOMBRE.test(nombre) && IPV4.test(ip) && !!zona
  const sinLista = (lst: string) => acciones.filter((a) => a.lista === lst && elegidas.has(a.id))
  const backendInfo = backends.find((b) => b.id === backend)

  async function interpretar() {
    if (!textoPrompt.trim()) return
    setInterpretando(true); setError(null)
    const r = await interpretarPromptConectividad(nombre || null, textoPrompt.trim(), usarLlm)
    setInterpretando(false)
    if (r.status !== 200) {
      setError(String(r.datos.error ?? `HTTP ${r.status}`))
      return
    }
    setPropuesta(r.datos as unknown as PropuestaPrompt)
  }

  function aplicarPropuesta() {
    if (!propuesta) return
    const p = propuesta.propuesta
    setBackend(p.backend)
    setPapel(p.papel)
    setElegidas(new Set(p.acciones_permitidas))
    setServicios(p.servicios_permitidos.join(", "))
    setCualquiera(p.cuentas_cualquiera)
    setCuentas(p.cuentas_cualquiera ? "" : p.cuentas_permitidas.join(", "))
    setPromptHashAplicado(propuesta.prompt_hash)
    if (p.puede_aplicar_politica && p.automatizacion_equipo !== "heredar") {
      setPosturaAplicada(p.automatizacion_equipo)
      setAplicarPolitica(true)
    } else {
      setPosturaAplicada(null)
      setAplicarPolitica(false)
    }
    toast({
      type: "success",
      title: "Propuesta aplicada al formulario",
      description: "Revisa el backend, las acciones y las listas antes de generar el paquete.",
    })
  }

  async function guardarReglas() {
    setOcupado(true); setError(null)
    const r = await guardarInventario({
      nombre, papel, backend, acciones: [...elegidas], servicios: lista(servicios),
      cuentas: cualquiera ? [] : lista(cuentas), cuentas_cualquiera: cualquiera,
      ...(promptHashAplicado ? { prompt_hash: promptHashAplicado } : {}),
      ...(aplicarPolitica && posturaAplicada ? { aplicar_politica: true, automatizacion_equipo: posturaAplicada } : {}),
      ...(nuevo ? { ip, zona, funcion, criticidad, depende_de: depende, interfaz: interfaz.trim() || null } : {}),
    })
    setOcupado(false)
    if (r.status !== 200) { setError(String(r.datos.error ?? `HTTP ${r.status}`)); return }
    if (r.datos.politica_aplicada) {
      toast({ type: "success", title: `Política actualizada en ${nombre}`, description: `Postura aplicada: ${String(r.datos.politica_aplicada)}` })
    } else if (r.datos.politica_aviso) {
      toast({ type: "info", title: "Reglas guardadas (Política sin cambios)", description: String(r.datos.politica_aviso) })
    }
    onCambio(); setPaquete(null); setPaso(3)
  }
  async function leer() {
    setOcupado(true); setError(null)
    const r = await leerClaveHost(nombre)
    setOcupado(false)
    if (r.status === 200) setHost(r.datos as typeof host)
    else setError(String(r.datos.error ?? `HTTP ${r.status}`))
  }
  async function alta() {
    if (!host?.presentada) return
    setOcupado(true); setError(null)
    if (host.fijada !== host.presentada) {
      // la casilla «Coincide con la que imprimió el equipo» es la confirmación explícita
      const a = await aceptarClaveHost(nombre, host.presentada, !!host.fijada)
      if (a.status !== 200) { setOcupado(false); setError(String(a.datos.error ?? `HTTP ${a.status}`)); return }
    }
    if (primeraVez) {
      // ya está en el perfil: con la huella fijada, la prueba completa es su alta
      const p = await probarConexion(nombre, {})
      setOcupado(false)
      if (p.status === 200) setPrueba(p.datos as unknown as PruebaConexion)
      onCambio()
      if (p.status === 200 && (p.datos as { ok?: boolean }).ok) {
        toast({ type: "success", title: `${nombre} dado de alta`, description: "Verificado: el motor ya puede contener en él." }); onCerrar()
      } else setError(p.status === 200 ? "la prueba no pasa: revisa sus pasos" : String(p.datos.error ?? `HTTP ${p.status}`))
      return
    }
    const r = await darDeAlta(nombre, host.presentada)
    setOcupado(false)
    if (r.datos.prueba) setPrueba(r.datos.prueba as PruebaConexion)
    onCambio()
    if (r.status === 200) { toast({ type: "success", title: `${nombre} dado de alta`, description: "El motor ya puede contener en él." }); onCerrar() }
    else setError(String(r.datos.error ?? `HTTP ${r.status}`))
  }
  function descargar() {
    if (!paquete) return
    const url = URL.createObjectURL(new Blob([paquete.contenido], { type: "text/plain" }))
    const a = document.createElement("a"); a.href = url; a.download = paquete.nombre; a.click()
    URL.revokeObjectURL(url)
  }
  async function copiar() {
    try { await navigator.clipboard.writeText(paquete?.contenido ?? ""); toast({ type: "success", title: "Paquete copiado" }) }
    catch { toast({ type: "error", title: "El navegador no permitió copiar" }) }
  }

  const pasos: { n: Paso; t: string }[] = existente
    ? [{ n: 2, t: "Papel y reglas" }, { n: 3, t: "Paquete de corrección" }]
    : primeraVez ? [{ n: 2, t: "Papel y reglas" }, { n: 3, t: "Paquete de alta" }, { n: 4, t: "Verificar y dar de alta" }]
    : [{ n: 1, t: "Inventario" }, { n: 2, t: "Papel y reglas" }, { n: 3, t: "Paquete de alta" }, { n: 4, t: "Verificar y dar de alta" }]
  return (
    <Capa titulo={existente ? `Papel y reglas de ${nombre}` : equipo ? `Alta de ${nombre}` : "Añadir equipo"} onCerrar={onCerrar}>
      <ol className="flex border-b border-border">
        {pasos.map((p) => (
          <li key={p.n} aria-current={p.n === paso ? "step" : undefined}
            className={cn("flex flex-1 items-center gap-2 border-r border-border px-4 py-2.5 text-[12.5px] last:border-r-0",
              p.n === paso ? "bg-primary/7 font-semibold" : "text-muted-foreground")}>
            <span className={cn("grid size-[22px] shrink-0 place-items-center rounded-full text-[11.5px]",
              p.n < paso ? "bg-ok/18 text-ok" : p.n === paso ? "bg-primary text-primary-foreground" : "bg-muted")}>{p.n < paso ? "✓" : p.n - (existente || primeraVez ? 1 : 0)}</span>{p.t}
          </li>
        ))}
      </ol>
      <div className="space-y-4 px-5 py-4">
        {error && <p role="alert" className="rounded-md border border-critico/35 bg-critico/10 px-3 py-2 text-[13px] text-critico">{error}</p>}

        {paso === 1 && (
          <>
            <div className="grid gap-3 sm:grid-cols-3">
              <Etiqueta id="al-nombre" texto="Nombre" ayuda="Minúsculas, números y guiones."><input id="al-nombre" className={campo} value={nombre} onChange={(e) => setNombre(e.target.value.trim())} disabled={!!equipo} /></Etiqueta>
              <Etiqueta id="al-ip" texto="IP" ayuda="Dentro de las redes internas del perfil."><input id="al-ip" className={cn(campo, "font-mono")} value={ip} onChange={(e) => setIp(e.target.value.trim())} /></Etiqueta>
              <Etiqueta id="al-zona" texto="Zona"><select id="al-zona" className={campo} value={zona} onChange={(e) => setZona(e.target.value)}>{(d.zonas ?? []).map((z) => <option key={z}>{z}</option>)}</select></Etiqueta>
              <Etiqueta id="al-funcion" texto="Función"><input id="al-funcion" className={campo} value={funcion} maxLength={80} onChange={(e) => setFuncion(e.target.value)} /></Etiqueta>
              <Etiqueta id="al-crit" texto="Criticidad" ayuda="El motor la usa para decidir qué automatiza."><select id="al-crit" className={campo} value={criticidad} onChange={(e) => setCriticidad(e.target.value)}>{(d.criticidades ?? ["baja", "media", "alta"]).map((c) => <option key={c}>{c}</option>)}</select></Etiqueta>
              <Etiqueta id="al-if" texto="Interfaz (opcional)" ayuda="Para poder limitar su banda."><input id="al-if" className={cn(campo, "font-mono")} value={interfaz} placeholder="eth1" onChange={(e) => setInterfaz(e.target.value.trim())} /></Etiqueta>
            </div>
            <div className="space-y-1.5 text-[12.5px]">
              <div className="font-medium">Depende de</div>
              <div className="flex flex-wrap gap-1.5">{(d.activos ?? []).map((a) => (
                <button key={a} type="button" aria-pressed={depende.includes(a)} onClick={() => setDepende((x) => x.includes(a) ? x.filter((y) => y !== a) : [...x, a])}
                  className={cn("rounded-full border px-2.5 py-0.5 font-mono text-xs", depende.includes(a) ? "border-primary/45 bg-primary/12" : "border-border text-muted-foreground")}>{a}</button>))}</div>
            </div>
            <div className="flex justify-end"><Boton tono="pri" onClick={() => setPaso(2)} disabled={!paso1Ok}>Siguiente: papel y reglas</Boton></div>
          </>
        )}

        {paso === 2 && (
          <>
            {/* Asistente por prompt: traduce intención en lenguaje natural a catálogo cerrado + backend */}
            <div className="rounded-[10px] border border-primary/30 bg-primary/5 px-3.5 py-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2 text-[13px] font-semibold">
                  <Sparkles className="size-4 text-primary" aria-hidden />
                  <span>Asistente por prompt</span>
                  <span className="rounded bg-primary/15 px-1.5 py-0.5 text-[10.5px] font-medium text-primary">catálogo cerrado</span>
                </div>
                <button type="button" onClick={() => setVerPrompt((v) => !v)}
                  className="text-xs font-medium text-primary hover:underline">
                  {verPrompt ? "Ocultar asistente" : "Describir política con un prompt"}
                </button>
              </div>
              {!verPrompt && (
                <p className="mt-1 text-[12px] text-muted-foreground">
                  Escribe en lenguaje natural qué equipo es, su cortafuegos (iptables, nftables, UFW, firewalld, OpenWrt) y qué acciones se pueden o no bloquear.
                </p>
              )}
              {verPrompt && (
                <div className="mt-2.5 space-y-2.5">
                  <div className="flex flex-wrap items-center gap-1.5 text-[11.5px]">
                    <span className="text-muted-foreground">Ejemplos:</span>
                    {EJEMPLOS_PROMPT.map((ej) => (
                      <button key={ej.etiqueta} type="button" onClick={() => setTextoPrompt(ej.texto)}
                        className="rounded-full border border-border bg-card px-2.5 py-0.5 text-[11.5px] hover:border-primary/50 hover:bg-primary/5">
                        {ej.etiqueta}
                      </button>
                    ))}
                  </div>
                  <label htmlFor="al-prompt" className="sr-only">Describe el equipo y qué se puede o no bloquear</label>
                  <textarea id="al-prompt" rows={3} maxLength={1500} value={textoPrompt}
                    onChange={(e) => setTextoPrompt(e.target.value)}
                    placeholder="Ej.: Servidor web Ubuntu con UFW. Permite bloquear IPs atacantes y parar nginx, pero nunca cerrar puertos 80 ni 443 ni bloquear cuentas. Toda contención requiere aprobación humana."
                    className="w-full rounded-[7px] border border-border bg-card px-2.5 py-2 text-[12.5px] leading-snug outline-none focus:border-ring" />
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <label className="flex items-center gap-2 text-[12px] text-muted-foreground">
                      <input type="checkbox" className="size-3.5 accent-primary" checked={usarLlm} onChange={(e) => setUsarLlm(e.target.checked)} />
                      Usar modelo LLM local (si no responde, pasa al modo determinista)
                    </label>
                    <Boton tono="pri" onClick={interpretar} disabled={interpretando || !textoPrompt.trim()}>
                      <Sparkles className="size-3.5" aria-hidden />
                      {interpretando ? "Interpretando…" : "Interpretar y proponer"}
                    </Boton>
                  </div>

                  {propuesta && (
                    <div className="space-y-2.5 rounded-lg border border-border bg-card p-3 text-[12.5px]" aria-label="Vista previa de propuesta">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-semibold">Propuesta generada</span>
                        <span className="rounded bg-primary/12 px-1.5 py-0.5 text-[11px] font-medium text-primary">
                          {propuesta.propuesta.backend_nombre}
                        </span>
                        <span className="rounded bg-muted px-1.5 py-0.5 font-mono text-[11px] text-muted-foreground">
                          {propuesta.origen === "llm" ? `LLM${propuesta.modelo ? ` · ${propuesta.modelo}` : ""}`
                            : propuesta.origen === "determinista_fallback" ? "Respaldo determinista" : "Determinista"}
                        </span>
                      </div>
                      <p className="text-[12.5px] text-foreground">{propuesta.propuesta.resumen}</p>

                      {propuesta.advertencias.length > 0 && (
                        <ul role="status" className="space-y-1 rounded-md border border-aviso/35 bg-aviso/10 px-2.5 py-2 text-[11.5px] text-aviso">
                          {propuesta.advertencias.map((av, i) => <li key={i}>• {av}</li>)}
                        </ul>
                      )}

                      <div className="grid gap-2 sm:grid-cols-2">
                        <div className="rounded-md border border-ok/30 bg-ok/5 px-2.5 py-2">
                          <div className="mb-1 text-[11px] font-semibold text-ok">Permitidas ({propuesta.propuesta.acciones_efectivas.length})</div>
                          <div className="flex flex-wrap gap-1">
                            {propuesta.propuesta.acciones_efectivas.map((a) => (
                              <span key={a} className="rounded bg-ok/15 px-1.5 py-0.5 font-mono text-[10.5px] text-ok">{a}</span>
                            ))}
                          </div>
                        </div>
                        <div className="rounded-md border border-border bg-muted/40 px-2.5 py-2">
                          <div className="mb-1 text-[11px] font-semibold text-muted-foreground">Vetadas ({propuesta.acciones_vetadas.length})</div>
                          <div className="flex flex-wrap gap-1">
                            {propuesta.acciones_vetadas.map((a) => (
                              <span key={a} className="rounded bg-muted px-1.5 py-0.5 font-mono text-[10.5px] text-muted-foreground line-through">{a}</span>
                            ))}
                          </div>
                        </div>
                      </div>

                      <div className="flex flex-wrap gap-x-4 gap-y-1 text-[11.5px] text-muted-foreground">
                        <span>Postura: <b className="font-medium text-foreground">{ETIQUETA_POSTURA[propuesta.propuesta.automatizacion_equipo] ?? propuesta.propuesta.automatizacion_equipo}</b></span>
                        {propuesta.propuesta.puertos_protegidos.length > 0 && (
                          <span>Puertos protegidos: <b className="font-mono font-medium text-foreground">{propuesta.propuesta.puertos_protegidos.join(", ")}</b></span>
                        )}
                      </div>

                      <details className="rounded-md border border-border bg-muted/30 px-2.5 py-1.5">
                        <summary className="cursor-pointer text-[11.5px] font-medium text-foreground">
                          Comandos que autorizará <code>mdr-accion</code> ({propuesta.reglas_envoltorio.length} reglas)
                        </summary>
                        <pre className="mt-2 max-h-40 overflow-auto rounded bg-[#0d1117] px-3 py-2 font-mono text-[11px] leading-relaxed text-[#c9d4e0]">
                          {propuesta.reglas_envoltorio.join("\n")}
                        </pre>
                        {propuesta.init_requerido && propuesta.init_preview && (
                          <div className="mt-2">
                            <div className="text-[11px] font-medium text-muted-foreground">Inicialización idempotente incluida en el paquete de alta:</div>
                            <pre className="mt-1 max-h-32 overflow-auto rounded bg-[#0d1117] px-3 py-2 font-mono text-[10.5px] leading-relaxed text-[#c9d4e0]">
                              {propuesta.init_preview}
                            </pre>
                          </div>
                        )}
                      </details>

                      <div className="flex flex-wrap justify-end gap-2 pt-1">
                        <Boton onClick={() => setPropuesta(null)}>Descartar</Boton>
                        <Boton tono="pri" onClick={aplicarPropuesta}>Aplicar propuesta al formulario</Boton>
                      </div>
                    </div>
                  )}
                </div>
              )}
            </div>

            <p className="text-[12.5px] text-muted-foreground">El papel y el cortafuegos deciden qué acciones del catálogo le aplican y qué comandos incluirá su envoltorio <code>mdr-accion</code>.</p>

            <div className="grid gap-3 sm:grid-cols-2">
              <Etiqueta id="al-backend" texto="Cortafuegos / backend del equipo"
                ayuda={backendInfo ? `${backendInfo.descripcion}${backendInfo.init_requerido ? " El paquete inicializa sus sets de forma idempotente." : ""}` : undefined}>
                <select id="al-backend" className={campo} value={backend} onChange={(e) => setBackend(e.target.value)}>
                  {backends.map((b) => <option key={b.id} value={b.id}>{b.nombre}</option>)}
                </select>
              </Etiqueta>
              {posturaAplicada && (
                <div className="flex flex-col justify-center rounded-md border border-primary/30 bg-primary/5 px-3 py-2 text-[12px]">
                  <label className="flex items-start gap-2">
                    <input type="checkbox" className="mt-0.5 size-4 accent-primary" checked={aplicarPolitica} onChange={(e) => setAplicarPolitica(e.target.checked)} />
                    <span>
                      <b className="font-medium">Aplicar también en Políticas</b>
                      <span className="block text-[11.5px] text-muted-foreground">{ETIQUETA_POSTURA[posturaAplicada]}</span>
                    </span>
                  </label>
                </div>
              )}
            </div>

            <div className="grid gap-2.5 sm:grid-cols-3" role="radiogroup" aria-label="Papel del equipo">
              {papeles.map((p) => (
                <button key={p.id} type="button" role="radio" aria-checked={papel === p.id} onClick={() => elegirPapel(p.id)}
                  className={cn("rounded-[10px] border px-3 py-2.5 text-left text-[12.5px]", papel === p.id ? "border-primary ring-3 ring-primary/15" : "border-border")}>
                  <b className="mb-0.5 block text-[13.5px]">{p.nombre}</b>{p.descripcion}
                </button>
              ))}
            </div>
            <fieldset className="grid gap-x-5 gap-y-1.5 sm:grid-cols-2">
              <legend className="mb-1.5 text-[12.5px] font-medium">Acciones que admite</legend>
              {acciones.map((a) => (
                <label key={a.id} className="flex items-center gap-2 text-[12.5px]">
                  <input type="checkbox" className="size-4 accent-primary" checked={elegidas.has(a.id)} onChange={() => alternar(a.id)} />
                  <span className="font-mono text-xs">{a.id}</span>
                  {a.nunca_automatica && <span className="text-[11px] text-muted-foreground">· nunca automática</span>}
                </label>
              ))}
            </fieldset>
            <div className="grid gap-3 sm:grid-cols-2">
              <Etiqueta id="al-serv" texto="Servicios que se pueden parar" ayuda={sinLista("servicios").length && !lista(servicios).length ? "Sin lista no se podrá parar ninguno: nunca «cualquier servicio»." : "Separados por comas."}>
                <input id="al-serv" className={cn(campo, "font-mono")} value={servicios} placeholder="nginx" onChange={(e) => setServicios(e.target.value)} /></Etiqueta>
              <Etiqueta id="al-cuentas" texto="Cuentas que se pueden bloquear" ayuda={cualquiera
                ? "El envoltorio admite cualquier cuenta salvo root y las del sistema, que nunca se bloquean."
                : "Nunca root ni las cuentas del sistema."}>
                <input id="al-cuentas" className={cn(campo, "font-mono disabled:bg-muted")} value={cualquiera ? "" : cuentas} disabled={cualquiera}
                  placeholder={cualquiera ? "cualquiera salvo las del sistema" : "appqr"} onChange={(e) => setCuentas(e.target.value)} />
                <label className="flex items-center gap-2 text-[12px]"><input type="checkbox" className="size-4 accent-primary" checked={cualquiera} onChange={(e) => setCualquiera(e.target.checked)} />
                  Cualquier cuenta salvo las del sistema (para las que crea el atacante)</label></Etiqueta>
            </div>
            <div className="flex justify-between">
              {!existente && !primeraVez ? <Boton onClick={() => setPaso(1)}>Atrás</Boton> : <span />}
              <Boton tono="pri" onClick={guardarReglas} disabled={ocupado || elegidas.size === 0}>{ocupado ? "Guardando…" : existente ? "Guardar y generar el paquete de corrección" : "Generar el paquete de alta"}</Boton>
            </div>
          </>
        )}

        {paso === 3 && (
          <>
            <div className="flex flex-wrap items-center gap-2">
              <div className="inline-flex gap-0.5 rounded-[8px] border border-border bg-muted p-0.5 text-[12.5px]" role="tablist" aria-label="Formato del paquete">
                {([["script", "Script"], ["ansible", "Ansible"], ["sudoers", "Solo el sudoers"]] as const).map(([f, t]) => (
                  <button key={f} type="button" role="tab" aria-selected={formato === f} onClick={() => { setFormato(f); setPaquete(null) }}
                    className={cn("rounded-[6px] px-3 py-1", formato === f ? "bg-card font-medium shadow-sm" : "text-muted-foreground")}>{t}</button>))}
              </div>
              <span className="ml-auto" />
              <Boton onClick={copiar} disabled={!paquete}>Copiar</Boton>
              <Boton tono="pri" onClick={descargar} disabled={!paquete}>Descargar {paquete?.nombre ?? ""}</Boton>
            </div>
            <pre className="max-h-[420px] overflow-auto rounded-lg bg-[#0d1117] px-4 py-3 font-mono text-[11.5px] leading-relaxed text-[#c9d4e0]">{paquete?.contenido ?? "Generando…"}</pre>
            <p className="text-xs text-muted-foreground">Lo ejecuta el administrador del cliente, a mano o con su herramienta de configuración. Solo lleva la clave <b>pública</b> del conector: la plataforma no pide ni guarda contraseñas de administrador.</p>
            <div className="flex justify-between">
              <Boton onClick={() => setPaso(2)}>Atrás</Boton>
              {existente ? <Boton tono="pri" onClick={onCerrar}>Hecho: vuelve a probar el equipo</Boton>
                : <Boton tono="pri" onClick={() => setPaso(4)}>Ya está ejecutado</Boton>}
            </div>
          </>
        )}

        {paso === 4 && (
          <>
            <div className="grid gap-4 sm:grid-cols-[1.25fr_1fr]">
              <div className="space-y-2 text-[12.5px]">
                <div className="font-medium">Clave que presenta {nombre} ahora</div>
                {host ? <div className="rounded-md border border-border bg-muted px-2.5 py-2 font-mono text-[12.5px] [overflow-wrap:anywhere]">{host.presentada ?? "no responde"}</div>
                  : <Boton onClick={leer} disabled={ocupado}>Leer la clave del equipo</Boton>}
                <p className="text-[11.5px] text-muted-foreground">Compárala con la línea {host?.tipo ? `(${host.tipo})` : ""} que imprimió el paquete en el equipo. Si no coincide, o la imprimió otro equipo (mira su <code>root@…</code>), no sigas.</p>
                {host?.presentada && (
                  <label className="flex items-center gap-2"><input type="checkbox" className="size-4 accent-primary" checked={coincide} onChange={(e) => setCoincide(e.target.checked)} />Coincide con la que imprimió el equipo</label>
                )}
              </div>
              <div className="space-y-2 text-[12.5px]">
                <div className="font-medium">Prueba</div>
                {prueba ? <Pasos p={prueba} /> : <p className="text-muted-foreground">Al dar de alta se prueba la conexión completa: entrar, el catálogo, la denegación y que sudo coincida con su papel.</p>}
              </div>
            </div>
            <div className="flex justify-between">
              <Boton onClick={() => setPaso(3)}>Atrás</Boton>
              <Boton tono="pri" onClick={alta} disabled={!host?.presentada || !coincide || ocupado}>{ocupado ? "Probando…" : `Dar de alta ${nombre}`}</Boton>
            </div>
          </>
        )}
      </div>
    </Capa>
  )
}
