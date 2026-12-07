import { useEffect, useState } from "react"
import { Play, Plus, Sparkles, Trash2 } from "lucide-react"
import {
  guardarInventario, getPaquete, leerClaveHost, aceptarClaveHost, darDeAlta, probarConexion,
  interpretarPromptConectividad, simularPoliticaEquipo,
  type Conectividad as Datos, type EquipoConectividad, type FormatoPaquete, type PropuestaPrompt,
  type PruebaConexion, type ReglaTriaje, type ResultadoSimulacion,
} from "@/api"
import { useToast } from "@/components/ui/use-toast"
import { cn } from "@/lib/utils"
import { Boton, Capa, Pasos } from "./ConectividadUi"

// Asistente «Añadir equipo» (y «Papel y reglas» de un equipo existente). El MDR nunca ve una credencial
// de administrador: genera el paquete de alta del equipo (POSIX .sh/Ansible, Windows .ps1, MikroTik .rsc
// o guía API sin secretos en disco), el administrador del cliente lo ejecuta, y la plataforma verifica.

type Paso = 1 | 2 | 3 | 4
const NOMBRE = /^[a-z0-9][a-z0-9-]{1,30}$/
const IPV4 = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/
const lista = (t: string) => t.split(/[\s,]+/).map((x) => x.trim()).filter(Boolean)
const campo = "h-8 w-full rounded-[7px] border border-border bg-card px-2.5 text-[13px] outline-none focus:border-ring"

const BACKENDS_DEFECTO = [
  { id: "linux_iptables", nombre: "Linux · iptables", descripcion: "Cortafuegos clásico con iptables y service.", init_requerido: false, transporte_defecto: "ssh_clave", familia: "linux" },
  { id: "linux_nftables", nombre: "Linux · nftables", descripcion: "Cortafuegos moderno con sets idempotentes en tabla inet mdr y systemctl.", init_requerido: true, transporte_defecto: "ssh_clave", familia: "linux" },
  { id: "linux_ufw", nombre: "Linux · UFW (Ubuntu)", descripcion: "Servidores Ubuntu/Debian administrados con UFW y systemctl.", init_requerido: false, transporte_defecto: "ssh_clave", familia: "linux" },
  { id: "linux_firewalld", nombre: "Linux · firewalld (RHEL/Rocky)", descripcion: "Servidores RHEL, Rocky y AlmaLinux con firewall-cmd y systemctl.", init_requerido: false, transporte_defecto: "ssh_clave", familia: "linux" },
  { id: "openwrt_nft", nombre: "OpenWrt · nftables (fw4)", descripcion: "Routers y gateways OpenWrt basados en nftables.", init_requerido: true, transporte_defecto: "ssh_clave", familia: "linux" },
  { id: "windows_firewall", nombre: "Windows · Firewall (PowerShell/OpenSSH)", descripcion: "Servidores y puestos Windows con envoltorio mdr-accion.ps1.", init_requerido: false, transporte_defecto: "ssh_windows", familia: "windows" },
  { id: "mikrotik_routeros", nombre: "MikroTik · RouterOS (SSH)", descripcion: "Routers MikroTik con usuario acotado y address-list mdr_bloqueados.", init_requerido: false, transporte_defecto: "ssh_routeros", familia: "red" },
  { id: "opnsense_api", nombre: "OPNsense · API REST HTTPS", descripcion: "Cortafuegos OPNsense por API HTTPS sin SSH root.", init_requerido: false, transporte_defecto: "api_https", familia: "api" },
  { id: "pfsense_api", nombre: "pfSense · API REST HTTPS", descripcion: "Cortafuegos pfSense por API HTTPS sin SSH root.", init_requerido: false, transporte_defecto: "api_https", familia: "api" },
  { id: "fortigate_api", nombre: "FortiGate · API REST FortiOS", descripcion: "Cortafuegos FortiGate por API REST v2 con perfil accprofile acotado.", init_requerido: false, transporte_defecto: "api_https", familia: "api" },
]

const TRANSPORTES_DEFECTO = [
  { id: "ssh_clave", nombre: "SSH · vía nodo de gestión", descripcion: "SSH por clave pública desde el nodo de gestión.", requiere_api: false },
  { id: "ssh_directo", nombre: "SSH · directo desde el host", descripcion: "SSH por clave pública directo desde el servidor MDR.", requiere_api: false },
  { id: "ssh_windows", nombre: "Windows · OpenSSH + mdr-accion.ps1", descripcion: "OpenSSH en Windows ejecutando mdr-accion.ps1.", requiere_api: false },
  { id: "ssh_routeros", nombre: "MikroTik · SSH RouterOS", descripcion: "SSH por clave hacia RouterOS sin sudo.", requiere_api: false },
  { id: "api_https", nombre: "API REST HTTPS", descripcion: "API HTTPS con token leído desde variable de entorno.", requiere_api: true },
  { id: "docker_exec", nombre: "Contenedor local (docker exec)", descripcion: "Ejecución directa en contenedor local sin SSH.", requiere_api: false },
]

const EJEMPLOS_PROMPT = [
  {
    etiqueta: "Solo puerto 80 · TTL 30m",
    texto: "Solo bloqueame ataques que lleguen al puerto 80 a los demas puertos no bloquees nada, durante 30 minutos y nunca bloquees a 10.0.0.5.",
  },
  {
    etiqueta: "Ubuntu · UFW web",
    texto: "Servidor web Ubuntu con UFW: permite bloquear IPs y puerto 80, parar nginx, nunca bloquear puertos 22 ni 443 ni parar postgresql; siempre con aprobación humana.",
  },
  {
    etiqueta: "Debian · nftables BD",
    texto: "Servidor de base de datos Debian 12 con nftables: solo permitir observación y bloquear IPs atacantes durante 60 minutos; nunca parar servicios ni bloquear puerto 5432; solo con analista.",
  },
  {
    etiqueta: "Windows · IIS",
    texto: "Servidor Windows Server con IIS: permite bloquear IPs y puertos TCP/UDP y parar w3svc, nunca bloquear 3389 ni 443, solo con analista.",
  },
  {
    etiqueta: "MikroTik · borde",
    texto: "Router MikroTik perimetral: bloquear IPs en tránsito durante 1 hora y aislar nodos comprometidos con analista; nunca bloquear 10.100.0.0/24.",
  },
  {
    etiqueta: "OPNsense · API",
    texto: "Cortafuegos OPNsense en el borde: bloquear IPs atacantes por 45 minutos y proteger 22 y 443.",
  },
]

const ETIQUETA_POSTURA: Record<string, string> = {
  heredar: "Heredar de la zona / política base",
  con_analista: "Solo con aprobación de analista (humano_siempre)",
  si_hay_certeza: "Automática si hay certeza (respetando frenos duros)",
}

const ACCIONES_REGLA = [
  { id: "BLOQUEAR_IP_PUERTO", t: "Bloquear IP + puerto" },
  { id: "BLOQUEAR_IP", t: "Bloquear IP completa" },
  { id: "BLOQUEAR_PUERTO", t: "Bloquear puerto TCP" },
  { id: "BLOQUEAR_PUERTO_UDP", t: "Bloquear puerto UDP" },
  { id: "LIMITAR_TASA_IP", t: "Limitar tasa por IP" },
  { id: "MATAR_CONEXION", t: "Cortar conexiones" },
  { id: "CERRAR_SERVICIO", t: "Parar servicio" },
  { id: "SOLO_OBSERVAR", t: "Solo observar (no bloquear)" },
  { id: "VETAR", t: "Vetar contención" },
  { id: "HEREDAR", t: "Heredar acción del motor" },
]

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
  onCerrar: () => void; onCambio: () => void | Promise<void>
}) {
  const toast = useToast()
  const primeraVez = !!equipo && equipo.alta !== "pendiente" && !equipo.huella_fijada && !equipo.protegido
  const existente = !!equipo && equipo.alta !== "pendiente" && !primeraVez
  const nuevo = !equipo || equipo.alta === "pendiente"
  const papeles = d.papeles ?? []
  const backends = d.backends?.length ? d.backends : BACKENDS_DEFECTO
  const transportes = d.transportes?.length ? d.transportes : TRANSPORTES_DEFECTO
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
  const [transporte, setTransporte] = useState(equipo?.transporte ?? backends.find((b) => b.id === (equipo?.backend ?? "linux_iptables"))?.transporte_defecto ?? "ssh_clave")
  const [apiUrl, setApiUrl] = useState(equipo?.conexion_api?.url ?? "")
  const [apiEnv, setApiEnv] = useState(equipo?.conexion_api?.secreto_env ?? "")
  const [apiTls, setApiTls] = useState(equipo?.conexion_api?.verificar_tls ?? true)
  const [elegidas, setElegidas] = useState<Set<string>>(() => new Set(equipo?.acciones ?? papeles.find((p) => p.id === (equipo?.papel ?? "servidor"))?.acciones ?? []))
  const [servicios, setServicios] = useState((equipo?.servicios ?? []).join(", "))
  const [serviciosProt, setServiciosProt] = useState((equipo?.servicios_protegidos ?? []).join(", "))
  const [cuentas, setCuentas] = useState((equipo?.cuentas ?? []).join(", "))
  const [cualquiera, setCualquiera] = useState(!!equipo?.cuentas_cualquiera)
  const [puertosBloq, setPuertosBloq] = useState((equipo?.puertos_bloqueables ?? []).join(", "))
  const [puertosProt, setPuertosProt] = useState((equipo?.puertos_protegidos ?? []).join(", "))
  const [origenesProt, setOrigenesProt] = useState((equipo?.origenes_protegidos ?? []).join(", "))
  const [ttlDefecto, setTtlDefecto] = useState(equipo?.ttl_defecto_min ? String(equipo.ttl_defecto_min) : "")
  const [reglasTriaje, setReglasTriaje] = useState<ReglaTriaje[]>(equipo?.reglas_triaje ?? [])
  const [formato, setFormato] = useState<FormatoPaquete>("script")
  const [paquete, setPaquete] = useState<{ nombre: string; contenido: string } | null>(null)
  const [host, setHost] = useState<{ presentada?: string | null; fijada?: string | null; tipo?: string | null } | null>(null)
  const [coincide, setCoincide] = useState(false)
  const [prueba, setPrueba] = useState<PruebaConexion | null>(null)
  const [ocupado, setOcupado] = useState(false)
  const [error, setError] = useState<string | null>(null)

  // Asistente por prompt v2
  const [verPrompt, setVerPrompt] = useState(!!abrirPrompt)
  const [textoPrompt, setTextoPrompt] = useState("")
  const [usarLlm, setUsarLlm] = useState(true)
  const [interpretando, setInterpretando] = useState(false)
  const [propuesta, setPropuesta] = useState<PropuestaPrompt | null>(null)
  const [promptHashAplicado, setPromptHashAplicado] = useState<string | null>(null)
  const [posturaAplicada, setPosturaAplicada] = useState<string | null>(null)
  const [aplicarPolitica, setAplicarPolitica] = useState(false)

  // Simulador interactivo en seco
  const [simulando, setSimulando] = useState(false)
  const [simRes, setSimRes] = useState<ResultadoSimulacion[] | null>(null)
  const [simPuerto, setSimPuerto] = useState("80")
  const [simProto, setSimProto] = useState<"tcp" | "udp">("tcp")
  const [simServicio, setSimServicio] = useState("")
  const [simIp, setSimIp] = useState("203.0.113.50")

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
  const elegirBackend = (id: string) => {
    setBackend(id)
    const bi = backends.find((b) => b.id === id)
    if (bi?.transporte_defecto) setTransporte(bi.transporte_defecto)
  }
  const alternar = (id: string) => setElegidas((s) => { const n = new Set(s); if (n.has(id)) n.delete(id); else n.add(id); return n })
  const paso1Ok = NOMBRE.test(nombre) && IPV4.test(ip) && !!zona
  const sinLista = (lst: string) => acciones.filter((a) => a.lista === lst && elegidas.has(a.id))
  const backendInfo = backends.find((b) => b.id === backend)
  const esApi = transporte === "api_https"

  function payloadPolitica() {
    const ttlNum = ttlDefecto.trim() ? Number(ttlDefecto.trim()) : null
    return {
      papel, backend, transporte,
      ...(esApi ? { conexion_api: { url: apiUrl.trim(), secreto_env: apiEnv.trim(), verificar_tls: apiTls } } : {}),
      acciones: [...elegidas],
      servicios: lista(servicios),
      servicios_protegidos: lista(serviciosProt),
      cuentas: cualquiera ? [] : lista(cuentas),
      cuentas_cualquiera: cualquiera,
      puertos_bloqueables: lista(puertosBloq),
      puertos_protegidos: lista(puertosProt),
      origenes_protegidos: lista(origenesProt),
      ttl_defecto_min: ttlNum && !Number.isNaN(ttlNum) ? ttlNum : null,
      reglas_triaje: reglasTriaje,
    }
  }

  async function interpretar() {
    if (!textoPrompt.trim()) return
    setInterpretando(true); setError(null)
    const r = await interpretarPromptConectividad(nombre || null, textoPrompt.trim(), usarLlm)
    setInterpretando(false)
    if (r.status !== 200) { setError(String(r.datos.error ?? `HTTP ${r.status}`)); return }
    setPropuesta(r.datos as unknown as PropuestaPrompt)
  }

  function aplicarPropuesta() {
    if (!propuesta) return
    const p = propuesta.propuesta
    setBackend(p.backend)
    if (p.transporte) setTransporte(p.transporte)
    setPapel(p.papel)
    setElegidas(new Set(p.acciones_permitidas))
    setServicios(p.servicios_permitidos.join(", "))
    setServiciosProt((p.servicios_protegidos ?? []).join(", "))
    setCualquiera(p.cuentas_cualquiera)
    setCuentas(p.cuentas_cualquiera ? "" : p.cuentas_permitidas.join(", "))
    setPuertosBloq((p.puertos_bloqueables ?? []).join(", "))
    setPuertosProt((p.puertos_protegidos_spec ?? p.puertos_protegidos.map((n) => `${n}/tcp`)).join(", "))
    setOrigenesProt((p.origenes_protegidos ?? []).join(", "))
    setTtlDefecto(p.ttl_defecto_min ? String(p.ttl_defecto_min) : "")
    setReglasTriaje(p.reglas_triaje ?? [])
    setPromptHashAplicado(propuesta.prompt_hash)
    if (p.puede_aplicar_politica && p.automatizacion_equipo !== "heredar") {
      setPosturaAplicada(p.automatizacion_equipo)
      setAplicarPolitica(true)
    } else {
      setPosturaAplicada(null)
      setAplicarPolitica(false)
    }
    toast({ type: "success", title: "Propuesta aplicada al formulario", description: "Revisa los puertos, reglas y backend antes de generar el paquete." })
  }

  async function simularAhora() {
    if (!nombre) return
    setSimulando(true); setError(null)
    const pt = Number(simPuerto) || 80
    const svc = simServicio.trim() || (pt === 80 ? "http" : pt === 443 ? "https" : pt === 22 ? "ssh" : pt === 53 ? "dns" : "app")
    const escenarios: Record<string, unknown>[] = [
      { nombre: `Prueba puerto ${pt}/${simProto}`, origen_ip: simIp.trim() || "203.0.113.50", puerto_destino: pt, protocolo: simProto, servicio: svc },
      { nombre: "Ataque HTTPS (443/tcp)", origen_ip: simIp.trim() || "203.0.113.50", puerto_destino: 443, protocolo: "tcp", servicio: "https" },
      { nombre: "Fuerza bruta SSH (22/tcp)", origen_ip: simIp.trim() || "203.0.113.50", puerto_destino: 22, protocolo: "tcp", servicio: "ssh" },
    ]
    if (simServicio.trim()) {
      escenarios.push({ nombre: `Parar servicio ${simServicio.trim()}`, origen_ip: simIp.trim() || "203.0.113.50", puerto_destino: pt, protocolo: simProto, servicio: simServicio.trim(), accion_prueba: "CERRAR_SERVICIO" })
    }
    const r = await simularPoliticaEquipo(nombre, payloadPolitica(), escenarios)
    setSimulando(false)
    if (r.status !== 200) { setError(String(r.datos.error ?? `HTTP ${r.status}`)); return }
    setSimRes((r.datos.resultados as ResultadoSimulacion[]) ?? [])
  }

  function agregarRegla() {
    setReglasTriaje((prev) => [
      ...prev,
      {
        nombre: `Regla ${prev.length + 1}`,
        cuando: { puertos: [80], protocolo: "tcp", direccion: "entrada", origen: "externo" },
        hacer: { accion: "BLOQUEAR_IP_PUERTO", postura: "heredar", ttl_min: ttlDefecto ? Number(ttlDefecto) || null : null },
      },
    ])
  }

  function actualizarRegla(idx: number, patch: (r: ReglaTriaje) => ReglaTriaje) {
    setReglasTriaje((prev) => prev.map((r, i) => (i === idx ? patch(r) : r)))
  }

  async function guardarReglas() {
    setOcupado(true); setError(null)
    const r = await guardarInventario({
      nombre, ...payloadPolitica(),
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
    if (!esApi && !host?.presentada) return
    setOcupado(true); setError(null)
    if (!esApi && host?.presentada && host.fijada !== host.presentada) {
      const a = await aceptarClaveHost(nombre, host.presentada, !!host.fijada)
      if (a.status !== 200) { setOcupado(false); setError(String(a.datos.error ?? `HTTP ${a.status}`)); return }
    }
    if (primeraVez) {
      const p = await probarConexion(nombre, {})
      setOcupado(false)
      if (p.status === 200) setPrueba(p.datos as unknown as PruebaConexion)
      await onCambio()
      if (p.status === 200 && (p.datos as { ok?: boolean }).ok) {
        toast({ type: "success", title: `${nombre} dado de alta`, description: "Verificado: el motor ya puede contener en él." }); onCerrar()
      } else setError(p.status === 200 ? "la prueba no pasa: revisa sus pasos" : String(p.datos.error ?? `HTTP ${p.status}`))
      return
    }
    const r = await darDeAlta(nombre, esApi ? null : (host?.presentada ?? null))
    setOcupado(false)
    if (r.datos.prueba) setPrueba(r.datos.prueba as PruebaConexion)
    await onCambio()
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
            {/* Asistente por prompt v2 */}
            <div className="rounded-[10px] border border-primary/30 bg-primary/5 px-3.5 py-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2 text-[13px] font-semibold">
                  <Sparkles className="size-4 text-primary" aria-hidden />
                  <span>Asistente por prompt</span>
                  <span className="rounded bg-primary/15 px-1.5 py-0.5 text-[10.5px] font-medium text-primary">política declarativa + catálogo cerrado</span>
                </div>
                <button type="button" onClick={() => setVerPrompt((v) => !v)} className="text-xs font-medium text-primary hover:underline">
                  {verPrompt ? "Ocultar asistente" : "Describir política con un prompt"}
                </button>
              </div>
              {!verPrompt && (
                <p className="mt-1 text-[12px] text-muted-foreground">
                  Describe en español el dispositivo (Linux, Windows, MikroTik, OPNsense/pfSense, FortiGate), qué puertos/servicios bloquear o proteger, IPs en lista blanca y TTL.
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
                    onKeyDown={(e) => {
                      if (e.key === "Enter" && !e.shiftKey && !e.nativeEvent.isComposing) {
                        e.preventDefault()
                        if (!interpretando && textoPrompt.trim()) void interpretar()
                      }
                    }}
                    placeholder="Ej.: Solo bloquéame ataques que lleguen al puerto 80; a los demás puertos no bloquees nada, durante 30 minutos y nunca bloquees a 10.0.0.5."
                    className="w-full rounded-[7px] border border-border bg-card px-2.5 py-2 text-[12.5px] leading-snug outline-none focus:border-ring" />
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <label className="flex items-center gap-2 text-[12px] text-muted-foreground">
                      <input type="checkbox" className="size-3.5 accent-primary" checked={usarLlm} onChange={(e) => setUsarLlm(e.target.checked)} />
                      Usar modelo LLM local (prioritario; si no responde, pasa al modo determinista)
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
                        <span className="rounded bg-primary/12 px-1.5 py-0.5 text-[11px] font-medium text-primary">{propuesta.propuesta.backend_nombre}</span>
                        {propuesta.propuesta.transporte && (
                          <span className="rounded bg-muted px-1.5 py-0.5 font-mono text-[11px] text-foreground">{propuesta.propuesta.transporte}</span>
                        )}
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
                        {!!propuesta.propuesta.puertos_bloqueables?.length && (
                          <span>Puertos bloqueables: <b className="font-mono font-medium text-foreground">{propuesta.propuesta.puertos_bloqueables.join(", ")}</b></span>
                        )}
                        {!!propuesta.propuesta.puertos_protegidos.length && (
                          <span>Puertos protegidos: <b className="font-mono font-medium text-foreground">{(propuesta.propuesta.puertos_protegidos_spec ?? propuesta.propuesta.puertos_protegidos).join(", ")}</b></span>
                        )}
                        {!!propuesta.propuesta.origenes_protegidos?.length && (
                          <span>IPs protegidas: <b className="font-mono font-medium text-foreground">{propuesta.propuesta.origenes_protegidos.join(", ")}</b></span>
                        )}
                        {propuesta.propuesta.ttl_defecto_min && (
                          <span>TTL: <b className="font-mono font-medium text-foreground">{propuesta.propuesta.ttl_defecto_min} min</b></span>
                        )}
                      </div>

                      {!!propuesta.propuesta.reglas_triaje?.length && (
                        <div className="rounded-md border border-border bg-muted/30 px-2.5 py-2 text-[11.5px]">
                          <div className="mb-1 font-semibold">Reglas condicionales de triaje ({propuesta.propuesta.reglas_triaje.length})</div>
                          <ol className="space-y-1">
                            {propuesta.propuesta.reglas_triaje.map((r, i) => (
                              <li key={i} className="flex flex-wrap items-center gap-1.5">
                                <span className="font-mono text-muted-foreground">{i + 1}.</span>
                                <span className="font-medium">{r.nombre}:</span>
                                <span className="rounded bg-muted px-1 font-mono text-[10.5px]">
                                  puertos={r.cuando.puertos === "*" ? "*" : r.cuando.puertos.join(",")} ({r.cuando.protocolo})
                                </span>
                                <span>→</span>
                                <span className="rounded bg-primary/12 px-1 font-mono text-[10.5px] text-primary">{r.hacer.accion}</span>
                                {r.hacer.ttl_min ? <span className="text-muted-foreground">({r.hacer.ttl_min} min)</span> : null}
                              </li>
                            ))}
                          </ol>
                        </div>
                      )}

                      {!!propuesta.simulacion?.length && (
                        <div className="rounded-md border border-border bg-muted/20 px-2.5 py-2 text-[11.5px]">
                          <div className="mb-1 font-semibold">Simulación automática en seco</div>
                          <ul className="space-y-1">
                            {propuesta.simulacion.map((s, i) => (
                              <li key={i} className="flex flex-wrap items-center justify-between gap-2">
                                <span>{s.escenario}</span>
                                <span className={cn("rounded px-1.5 py-0.5 font-mono text-[10.5px]",
                                  s.accion_final ? "bg-ok/15 text-ok" : "bg-muted text-muted-foreground")}>
                                  {s.accion_final ? `${s.accion_final}${s.requiere_humano ? " (analista)" : " (auto)"}${s.ttl_min ? ` · ${s.ttl_min}m` : ""}` : "Sin bloqueo"}
                                </span>
                              </li>
                            ))}
                          </ul>
                        </div>
                      )}

                      <details className="rounded-md border border-border bg-muted/30 px-2.5 py-1.5">
                        <summary className="cursor-pointer text-[11.5px] font-medium text-foreground">
                          Comandos que autorizará <code>mdr-accion</code> ({propuesta.reglas_envoltorio.length} reglas)
                        </summary>
                        <pre className="mt-2 max-h-40 overflow-auto rounded bg-[#0d1117] px-3 py-2 font-mono text-[11px] leading-relaxed text-[#c9d4e0]">
                          {propuesta.reglas_envoltorio.join("\n")}
                        </pre>
                        {propuesta.init_requerido && propuesta.init_preview && (
                          <div className="mt-2">
                            <div className="text-[11px] font-medium text-muted-foreground">Inicialización idempotente incluida en el paquete:</div>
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

            <p className="text-[12.5px] text-muted-foreground">El papel, el cortafuegos y el método de conexión deciden qué comandos incluirá el paquete del equipo y cómo responderá el motor de triaje.</p>

            {/* Dispositivo y conexión */}
            <div className="grid gap-3 sm:grid-cols-2">
              <Etiqueta id="al-backend" texto="Cortafuegos / backend del equipo"
                ayuda={backendInfo ? `${backendInfo.descripcion}${backendInfo.init_requerido ? " El paquete inicializa sus sets de forma idempotente." : ""}` : undefined}>
                <select id="al-backend" className={campo} value={backend} onChange={(e) => elegirBackend(e.target.value)}>
                  {backends.map((b) => <option key={b.id} value={b.id}>{b.nombre}</option>)}
                </select>
              </Etiqueta>
              <Etiqueta id="al-transporte" texto="Método de conexión (transporte)"
                ayuda={transportes.find((t) => t.id === transporte)?.descripcion}>
                <select id="al-transporte" className={campo} value={transporte} onChange={(e) => setTransporte(e.target.value)}>
                  {transportes.map((t) => <option key={t.id} value={t.id}>{t.nombre}</option>)}
                </select>
              </Etiqueta>
            </div>

            {esApi && (
              <div className="grid gap-3 rounded-md border border-border bg-muted/30 p-3 sm:grid-cols-3">
                <Etiqueta id="al-api-url" texto="URL API HTTPS" ayuda="Ej. https://10.0.0.1">
                  <input id="al-api-url" className={cn(campo, "font-mono")} value={apiUrl} placeholder="https://10.0.0.1" onChange={(e) => setApiUrl(e.target.value)} />
                </Etiqueta>
                <Etiqueta id="al-api-env" texto="Variable de entorno del token" ayuda="Sin secretos en disco (ej. MDR_API_OPNSENSE).">
                  <input id="al-api-env" className={cn(campo, "font-mono")} value={apiEnv} placeholder="MDR_API_OPNSENSE" onChange={(e) => setApiEnv(e.target.value.toUpperCase())} />
                </Etiqueta>
                <div className="flex items-center pt-4">
                  <label className="flex items-center gap-2 text-[12px]">
                    <input type="checkbox" className="size-4 accent-primary" checked={apiTls} onChange={(e) => setApiTls(e.target.checked)} />
                    Verificar certificado TLS
                  </label>
                </div>
              </div>
            )}

            {posturaAplicada && (
              <div className="rounded-md border border-primary/30 bg-primary/5 px-3 py-2 text-[12px]">
                <label className="flex items-start gap-2">
                  <input type="checkbox" className="mt-0.5 size-4 accent-primary" checked={aplicarPolitica} onChange={(e) => setAplicarPolitica(e.target.checked)} />
                  <span>
                    <b className="font-medium">Aplicar también en Políticas:</b> {ETIQUETA_POSTURA[posturaAplicada]}
                  </span>
                </label>
              </div>
            )}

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

            {/* Puertos, servicios, cuentas, IPs protegidas y TTL */}
            <div className="grid gap-3 sm:grid-cols-2">
              <Etiqueta id="al-pbloq" texto="Puertos bloqueables (opcional)" ayuda="Vacío = cualquier puerto no protegido. Ej.: 80/tcp, 8080/tcp, 53/udp.">
                <input id="al-pbloq" className={cn(campo, "font-mono")} value={puertosBloq} placeholder="80/tcp, 8080/tcp" onChange={(e) => setPuertosBloq(e.target.value)} />
              </Etiqueta>
              <Etiqueta id="al-pprot" texto="Puertos protegidos (veto duro)" ayuda="Nunca se bloquean ni en mdr-accion ni en triaje. Ej.: 22/tcp, 443/tcp.">
                <input id="al-pprot" className={cn(campo, "font-mono")} value={puertosProt} placeholder="22/tcp, 443/tcp, 5432/tcp" onChange={(e) => setPuertosProt(e.target.value)} />
              </Etiqueta>
              <Etiqueta id="al-serv" texto="Servicios que se pueden parar" ayuda={sinLista("servicios").length && !lista(servicios).length ? "Sin lista no se podrá parar ninguno: nunca «cualquier servicio»." : "Separados por comas."}>
                <input id="al-serv" className={cn(campo, "font-mono")} value={servicios} placeholder="nginx" onChange={(e) => setServicios(e.target.value)} />
              </Etiqueta>
              <Etiqueta id="al-serv-prot" texto="Servicios protegidos (veto duro)" ayuda="Nunca se detienen. Ej.: postgresql, ssh.">
                <input id="al-serv-prot" className={cn(campo, "font-mono")} value={serviciosProt} placeholder="postgresql, ssh" onChange={(e) => setServiciosProt(e.target.value)} />
              </Etiqueta>
              <Etiqueta id="al-cuentas" texto="Cuentas que se pueden bloquear" ayuda={cualquiera
                ? "El envoltorio admite cualquier cuenta salvo root y las del sistema, que nunca se bloquean."
                : "Nunca root ni las cuentas del sistema."}>
                <input id="al-cuentas" className={cn(campo, "font-mono disabled:bg-muted")} value={cualquiera ? "" : cuentas} disabled={cualquiera}
                  placeholder={cualquiera ? "cualquiera salvo las del sistema" : "appqr"} onChange={(e) => setCuentas(e.target.value)} />
                <label className="flex items-center gap-2 text-[12px]"><input type="checkbox" className="size-4 accent-primary" checked={cualquiera} onChange={(e) => setCualquiera(e.target.checked)} />
                  Cualquier cuenta salvo las del sistema (para las que crea el atacante)</label>
              </Etiqueta>
              <div className="grid gap-3 sm:grid-cols-[1.5fr_1fr]">
                <Etiqueta id="al-orig-prot" texto="IPs / CIDRs protegidos" ayuda="Lista blanca local: jamás se bloquean.">
                  <input id="al-orig-prot" className={cn(campo, "font-mono")} value={origenesProt} placeholder="10.0.0.5, 10.100.0.0/24" onChange={(e) => setOrigenesProt(e.target.value)} />
                </Etiqueta>
                <Etiqueta id="al-ttl" texto="TTL por defecto (min)" ayuda="Vacío = permanente.">
                  <input id="al-ttl" inputMode="numeric" className={cn(campo, "font-mono")} value={ttlDefecto} placeholder="30" onChange={(e) => setTtlDefecto(e.target.value.replace(/[^\d]/g, ""))} />
                </Etiqueta>
              </div>
            </div>

            {/* Editor visual de reglas condicionales + simulador */}
            <details className="rounded-lg border border-border bg-muted/20 px-3.5 py-2.5" open={reglasTriaje.length > 0}>
              <summary className="cursor-pointer text-[12.5px] font-semibold">
                Reglas condicionales de triaje ({reglasTriaje.length}) y simulador en seco
              </summary>
              <div className="mt-2.5 space-y-2.5">
                {reglasTriaje.length === 0 && (
                  <p className="text-xs text-muted-foreground">Sin reglas condicionales: el equipo sigue el mapeo general del motor. Añade reglas para filtrar por puerto, protocolo, acción o TTL.</p>
                )}
                {reglasTriaje.map((r, idx) => (
                  <div key={idx} className="grid items-end gap-2 rounded-md border border-border bg-card p-2.5 text-xs sm:grid-cols-[1.3fr_0.9fr_0.65fr_1.2fr_0.85fr_0.6fr_auto]">
                    <div>
                      <span className="mb-0.5 block text-[11px] text-muted-foreground">Nombre</span>
                      <input className={campo} value={r.nombre} onChange={(e) => actualizarRegla(idx, (x) => ({ ...x, nombre: e.target.value }))} />
                    </div>
                    <div>
                      <span className="mb-0.5 block text-[11px] text-muted-foreground">Puertos (* o lista)</span>
                      <input className={cn(campo, "font-mono")} value={r.cuando.puertos === "*" ? "*" : r.cuando.puertos.join(",")}
                        onChange={(e) => {
                          const v = e.target.value.trim()
                          const ps = v === "*" || !v ? "*" as const : v.split(/[\s,]+/).map(Number).filter((n) => n >= 1 && n <= 65535)
                          actualizarRegla(idx, (x) => ({ ...x, cuando: { ...x.cuando, puertos: ps === "*" || ps.length ? ps : "*" } }))
                        }} />
                    </div>
                    <div>
                      <span className="mb-0.5 block text-[11px] text-muted-foreground">Proto</span>
                      <select className={campo} value={r.cuando.protocolo} onChange={(e) => actualizarRegla(idx, (x) => ({ ...x, cuando: { ...x.cuando, protocolo: e.target.value } }))}>
                        <option value="cualquiera">todos</option><option value="tcp">tcp</option><option value="udp">udp</option>
                      </select>
                    </div>
                    <div>
                      <span className="mb-0.5 block text-[11px] text-muted-foreground">Acción</span>
                      <select className={campo} value={r.hacer.accion} onChange={(e) => actualizarRegla(idx, (x) => ({ ...x, hacer: { ...x.hacer, accion: e.target.value } }))}>
                        {ACCIONES_REGLA.map((a) => <option key={a.id} value={a.id}>{a.t}</option>)}
                      </select>
                    </div>
                    <div>
                      <span className="mb-0.5 block text-[11px] text-muted-foreground">Postura</span>
                      <select className={campo} value={r.hacer.postura} onChange={(e) => actualizarRegla(idx, (x) => ({ ...x, hacer: { ...x.hacer, postura: e.target.value } }))}>
                        <option value="heredar">heredar</option><option value="si_hay_certeza">certeza</option><option value="con_analista">analista</option>
                      </select>
                    </div>
                    <div>
                      <span className="mb-0.5 block text-[11px] text-muted-foreground">TTL m</span>
                      <input inputMode="numeric" className={cn(campo, "font-mono")} value={r.hacer.ttl_min ?? ""}
                        onChange={(e) => {
                          const n = e.target.value.trim() ? Number(e.target.value.trim()) : null
                          actualizarRegla(idx, (x) => ({ ...x, hacer: { ...x.hacer, ttl_min: n && !Number.isNaN(n) ? n : null } }))
                        }} />
                    </div>
                    <button type="button" aria-label={`Quitar regla ${idx + 1}`} onClick={() => setReglasTriaje((p) => p.filter((_, i) => i !== idx))}
                      className="grid size-8 place-items-center rounded-md border border-border text-muted-foreground hover:border-critico hover:text-critico">
                      <Trash2 className="size-3.5" />
                    </button>
                  </div>
                ))}
                <div className="flex flex-wrap items-center gap-2">
                  <Boton className="h-7 text-xs" onClick={agregarRegla}><Plus className="size-3.5" />Añadir regla</Boton>
                  {(existente || primeraVez) && (
                    <>
                      <span className="ml-auto text-xs text-muted-foreground">Simular:</span>
                      <input inputMode="numeric" aria-label="Puerto a simular" className="h-7 w-16 rounded border border-border bg-card px-2 font-mono text-xs" value={simPuerto} onChange={(e) => setSimPuerto(e.target.value.replace(/[^\d]/g, ""))} />
                      <select aria-label="Protocolo a simular" className="h-7 rounded border border-border bg-card px-1.5 font-mono text-xs" value={simProto} onChange={(e) => setSimProto(e.target.value as "tcp" | "udp")}>
                        <option value="tcp">tcp</option><option value="udp">udp</option>
                      </select>
                      <input aria-label="Servicio a simular (opcional)" className="h-7 w-24 rounded border border-border bg-card px-2 font-mono text-xs" placeholder="servicio" value={simServicio} onChange={(e) => setSimServicio(e.target.value.trim())} />
                      <input aria-label="IP origen a simular" className="h-7 w-28 rounded border border-border bg-card px-2 font-mono text-xs" value={simIp} onChange={(e) => setSimIp(e.target.value.trim())} />
                      <Boton className="h-7 text-xs" onClick={simularAhora} disabled={simulando}><Play className="size-3" />{simulando ? "Simulando…" : "Simular reglas"}</Boton>
                    </>
                  )}
                </div>
                {simRes && (
                  <div className="space-y-1 rounded-md border border-border bg-card p-2.5 text-xs">
                    {simRes.map((s, i) => (
                      <div key={i} className="flex flex-wrap items-center justify-between gap-2 border-b border-border/60 pb-1 last:border-b-0 last:pb-0">
                        <div>
                          <span className="font-medium">{s.escenario}</span>
                          {s.comando_preview && <code className="ml-2 rounded bg-muted px-1.5 py-0.5 text-[10.5px]">{s.comando_preview}</code>}
                          {!s.accion_final && s.motivo && <span className="ml-2 text-muted-foreground">· {s.motivo}</span>}
                        </div>
                        <span className={cn("rounded px-1.5 py-0.5 font-mono text-[10.5px]",
                          s.accion_final ? "bg-ok/15 text-ok" : "bg-muted text-muted-foreground")}>
                          {s.accion_final ? `${s.accion_final}${s.requiere_humano ? " · analista" : " · auto"}${s.ttl_min ? ` · ${s.ttl_min}m` : ""}` : "Sin bloqueo"}
                        </span>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </details>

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
              {esApi ? (
                <div className="space-y-2 text-[12.5px]">
                  <div className="font-medium">Verificación API HTTPS de {nombre}</div>
                  <div className="space-y-1 rounded-md border border-border bg-muted px-3 py-2 text-xs">
                    <div>Endpoint: <span className="font-mono text-foreground">{apiUrl || "sin configurar"}</span></div>
                    <div>Variable de secreto en el daemon: <span className="font-mono text-foreground">{apiEnv || "sin configurar"}</span></div>
                    <div>Certificado TLS: <span className="font-mono text-foreground">{apiTls ? "verificado" : "autofirmado permitido"}</span></div>
                  </div>
                  <p className="text-[11.5px] text-muted-foreground">Este equipo usa API REST HTTPS (no requiere clave de host SSH). El token se lee únicamente desde la variable de entorno del proceso.</p>
                </div>
              ) : (
                <div className="space-y-2 text-[12.5px]">
                  <div className="font-medium">Clave que presenta {nombre} ahora</div>
                  {host ? <div className="rounded-md border border-border bg-muted px-2.5 py-2 font-mono text-[12.5px] [overflow-wrap:anywhere]">{host.presentada ?? "no responde"}</div>
                    : <Boton onClick={leer} disabled={ocupado}>Leer la clave del equipo</Boton>}
                  <p className="text-[11.5px] text-muted-foreground">Compárala con la línea {host?.tipo ? `(${host.tipo})` : ""} que imprimió el paquete en el equipo. Si no coincide, o la imprimió otro equipo (mira su <code>root@…</code>), no sigas.</p>
                  {host?.presentada && (
                    <label className="flex items-center gap-2"><input type="checkbox" className="size-4 accent-primary" checked={coincide} onChange={(e) => setCoincide(e.target.checked)} />Coincide con la que imprimió el equipo</label>
                  )}
                </div>
              )}
              <div className="space-y-2 text-[12.5px]">
                <div className="font-medium">Prueba</div>
                {prueba ? <Pasos p={prueba} /> : <p className="text-muted-foreground">{esApi ? "Al dar de alta se comprueba que la URL responde y que la variable de entorno del token está disponible en el daemon." : "Al dar de alta se prueba la conexión completa: entrar, el catálogo, la denegación y que sudo coincida con su papel."}</p>}
              </div>
            </div>
            <div className="flex justify-between">
              <Boton onClick={() => setPaso(3)}>Atrás</Boton>
              <Boton tono="pri" onClick={alta} disabled={(!esApi && (!host?.presentada || !coincide)) || ocupado}>{ocupado ? "Probando…" : `Dar de alta ${nombre}`}</Boton>
            </div>
          </>
        )}
      </div>
    </Capa>
  )
}
