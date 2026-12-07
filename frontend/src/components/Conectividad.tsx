import { useEffect, useState } from "react"
import { RefreshCw, ShieldAlert, Sparkles, TriangleAlert } from "lucide-react"
import {
  getConectividad, probarConexion, probarEquipo, guardarConexion, guardarUsuarioDefecto, leerClaveHost, aceptarClaveHost,
  quitarInventario, sesionActual, operadorActual, generarClaveConector, ejecutarManiobraEquipo,
  type Conectividad as Datos, type EquipoConectividad, type OperacionManiobra, type PruebaConexion, type Fallo,
} from "@/api"
import { estadoEquipo, resumenConectividad, reglasDe, papelTexto, franjaPermisos, MODOS, type Tono } from "@/conectividad"
import { Cargando, SinConexion } from "./bits"
import { AlertDialog } from "@/components/ui/alert-dialog"
import { useToast } from "@/components/ui/use-toast"
import { cn } from "@/lib/utils"
import { Boton, Bloqueado, Seccion, Pasos, Deriva } from "./ConectividadUi"
import { AltaEquipo } from "./AltaEquipo"
import { RotacionClave } from "./RotacionClave"

// Vista «Conectividad»: cómo entra el conector a cada equipo, qué clave del host tiene fijada, si su sudo
// coincide con su papel y si la conexión funciona; y desde aquí, dar de alta equipos y rotar la clave.
// Probar y cambiar exigen operador identificado; la clave privada no llega nunca al navegador.

const TEXTO: Record<Tono, string> = { ok: "text-ok", aviso: "text-aviso", critico: "text-critico", neutro: "text-muted-foreground" }
const PUNTO: Record<Tono, string> = { ok: "bg-ok", aviso: "bg-aviso", critico: "bg-critico", neutro: "bg-muted-foreground/50" }
const PILDORA: Record<Tono, string> = { ok: "bg-ok/15 text-ok", aviso: "bg-aviso/15 text-aviso", critico: "bg-critico/15 text-critico", neutro: "bg-enrutado/15 text-enrutado" }
const corta = (h?: string | null) => (h ? `${h.slice(0, 10)}…${h.slice(-3)}` : null)
const fecha = (iso?: string | null) => {
  if (!iso) return "—"
  const t = new Date(iso)
  return isNaN(t.getTime()) ? iso : t.toLocaleString(undefined, { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" })
}
const MOTIVO_CORTO = "exige tu token de operador"
// El motivo real del candado: sin clave o sin configurar no se puede probar ni dar de alta, tenga o no token.
const motivoCorto = (d: Datos) => {
  if (d.falta_clave) return "falta la clave del conector: genérala arriba"
  if (d.modo === "sin_configurar") return "conector sin configurar"
  if (d.modo === "password") return "conector en modo contraseña"
  const m = d.permisos?.motivo ?? d.motivo_no_editable
  if (m && !/token|operador/i.test(m)) return m
  return MOTIVO_CORTO
}
const TEXTO_CAMBIO: Record<string, string> = {
  clave_host: "clave del host aceptada", prueba: "prueba", lectura_clave_host: "clave del host leída", inventario: "papel e inventario",
  alta: "dado de alta", equipo: "ajuste", usuario_defecto: "usuario por defecto",
  prompt_interpretado: "prompt interpretado", politica_equipo: "política del equipo", maniobra: "maniobra manual",
}

const MANIOBRAS: { id: OperacionManiobra; t: string; necesitaIp?: boolean; necesitaPuerto?: boolean; necesitaProto?: boolean; necesitaServicio?: boolean; esBloqueo?: boolean }[] = [
  { id: "bloquear_ip", t: "Bloquear IP", necesitaIp: true, esBloqueo: true },
  { id: "liberar_ip", t: "Liberar IP", necesitaIp: true },
  { id: "bloquear_ip_puerto", t: "Bloquear IP + Puerto", necesitaIp: true, necesitaPuerto: true, necesitaProto: true, esBloqueo: true },
  { id: "liberar_ip_puerto", t: "Liberar IP + Puerto", necesitaIp: true, necesitaPuerto: true, necesitaProto: true },
  { id: "bloquear_puerto", t: "Bloquear puerto TCP", necesitaPuerto: true, esBloqueo: true },
  { id: "liberar_puerto", t: "Liberar puerto TCP", necesitaPuerto: true },
  { id: "bloquear_puerto_udp", t: "Bloquear puerto UDP", necesitaPuerto: true, esBloqueo: true },
  { id: "liberar_puerto_udp", t: "Liberar puerto UDP", necesitaPuerto: true },
  { id: "parar_servicio", t: "Parar servicio", necesitaServicio: true, esBloqueo: true },
  { id: "arrancar_servicio", t: "Arrancar / liberar servicio", necesitaServicio: true },
]

type Asistente = { equipo: EquipoConectividad | null; paso?: 1 | 2 | 3 | 4; abrirPrompt?: boolean } | null

function Inspector({ d, e, onCambio, onAsistente }: { d: Datos; e: EquipoConectividad; onCambio: () => void | Promise<void>; onAsistente: (a: Asistente) => void }) {
  const toast = useToast()
  const est = estadoEquipo(e)
  const reg = reglasDe(e)
  const puede = d.permisos?.probar ?? d.editable
  const [puerto, setPuerto] = useState(String(e.puerto))
  const [usuario, setUsuario] = useState(e.ajustado && e.usuario !== (d.usuario_defecto ?? d.usuario_entorno) ? e.usuario : "")
  const [ocupado, setOcupado] = useState<null | "probar" | "guardar" | "leer" | "aceptar">(null)
  const [prueba, setPrueba] = useState<PruebaConexion | null>(e.ultima_prueba ?? null)
  const [host, setHost] = useState<{ fijada?: string | null; presentada?: string | null; coincide?: boolean } | null>(null)
  const [confirmar, setConfirmar] = useState(false)
  const [quitar, setQuitar] = useState(false)
  // Maniobras rápidas auditadas (bloquear/liberar IP, puerto o servicio bajo demanda)
  const [opMan, setOpMan] = useState<OperacionManiobra>("bloquear_ip_puerto")
  const [manIp, setManIp] = useState("")
  const [manPuerto, setManPuerto] = useState("80")
  const [manProto, setManProto] = useState<"tcp" | "udp">("tcp")
  const [manServicio, setManServicio] = useState(e.servicios?.[0] ?? "")
  const [manTtl, setManTtl] = useState(e.ttl_defecto_min ? String(e.ttl_defecto_min) : "")
  const [manMotivo, setManMotivo] = useState("")
  const [confirmarMan, setConfirmarMan] = useState(false)
  const [ejecutandoMan, setEjecutandoMan] = useState(false)
  const manInfo = MANIOBRAS.find((m) => m.id === opMan) ?? MANIOBRAS[0]
  const manListo = manMotivo.trim().length >= 3
    && (!manInfo.necesitaIp || manIp.trim().length >= 7)
    && (!manInfo.necesitaPuerto || (Number(manPuerto) >= 1 && Number(manPuerto) <= 65535))
    && (!manInfo.necesitaServicio || manServicio.trim().length >= 1)
  const defecto = d.usuario_defecto ?? d.usuario_entorno
  const puertoNum = /^\d+$/.test(puerto) ? Number(puerto) : NaN
  const puertoOk = puertoNum >= 1 && puertoNum <= 65535
  const cambiado = puertoNum !== e.puerto || (usuario || defecto) !== e.usuario
  const ajuste = { puerto: puertoOk && puertoNum !== 22 ? puertoNum : null, usuario: usuario.trim() || null }
  const editable = puede && !e.protegido
  const pendiente = e.alta === "pendiente"
  const sinFijar = !e.huella_fijada && !e.protegido && !pendiente     // primera vez: fijar, no «cambiada»

  const aviso = (titulo: string, r: { status: number; datos: Record<string, unknown> }) =>
    toast({ type: "error", title: titulo, description: String(r.datos.error ?? `HTTP ${r.status}`) })
  async function probar() {
    setOcupado("probar")
    const r = await probarConexion(e.nombre, ajuste)
    setOcupado(null)
    if (r.status === 200) setPrueba(r.datos as unknown as PruebaConexion)
    else aviso("No se pudo probar", r)
    onCambio()
  }
  async function guardar() {
    setOcupado("guardar")
    const r = await guardarConexion(e.nombre, ajuste)
    setOcupado(null)
    if (r.datos.prueba) setPrueba(r.datos.prueba as PruebaConexion)
    if (r.status === 200) toast({ type: "success", title: `Guardado: ${e.nombre}`, description: "La prueba pasó con los ajustes nuevos." })
    else if (r.status === 409 && r.datos.prueba) toast({ type: "error", title: "No se guardó: la prueba falló", description: "Revisa el resultado de la prueba." })
    else aviso("No se guardó", r)
    onCambio()
  }
  async function leer() {
    setOcupado("leer")
    const r = await leerClaveHost(e.nombre)
    setOcupado(null)
    if (r.status === 200) setHost(r.datos as typeof host)
    else aviso("No se pudo leer la clave del equipo", r)
  }
  async function aceptar(reemplazar = false) {
    if (!host?.presentada) return
    setOcupado("aceptar")
    const r = await aceptarClaveHost(e.nombre, host.presentada, reemplazar)
    setOcupado(null)
    if (r.status === 200) { toast({ type: "success", title: `Clave del host aceptada: ${e.nombre}` }); setHost(null); setPrueba(null) }
    else aviso("No se aceptó la clave", r)
    onCambio()
  }
  async function quitarInv() {
    const r = await quitarInventario(e.nombre)
    if (r.status === 200) toast({ type: "success", title: pendiente ? `Alta de ${e.nombre} quitada` : `${e.nombre} vuelve al catálogo completo` })
    else aviso("No se pudo", r)
    onCambio()
  }
  async function lanzarManiobra() {
    setEjecutandoMan(true)
    const r = await ejecutarManiobraEquipo({
      equipo: e.nombre, operacion: opMan, confirmar: true, motivo: manMotivo.trim(),
      ...(manInfo.necesitaIp ? { ip: manIp.trim() } : {}),
      ...(manInfo.necesitaPuerto ? { puerto: Number(manPuerto) } : {}),
      ...(manInfo.necesitaProto ? { proto: manProto } : {}),
      ...(manInfo.necesitaServicio ? { servicio: manServicio.trim() } : {}),
      ...(manInfo.esBloqueo && manTtl.trim() ? { ttl_min: Number(manTtl.trim()) } : {}),
    })
    setEjecutandoMan(false)
    setConfirmarMan(false)
    if (r.status === 200) {
      toast({ type: "success", title: `${manInfo.t} en ${e.nombre}`, description: String(r.datos.comando ?? "Ejecutado y verificado.") })
      setManMotivo("")
    } else {
      aviso(`No se pudo ejecutar: ${manInfo.t}`, r)
    }
    onCambio()
  }

  const cambiosEquipo = d.cambios.filter((c) => c.clave === e.nombre)
  const campo = "h-[30px] rounded-[7px] border border-border bg-card px-2.5 text-[13px] outline-none focus:border-ring disabled:bg-muted disabled:text-muted-foreground"
  const reglas = prueba?.reglas
  return (
    <section aria-label="Equipo" className="inspector overflow-hidden rounded-lg border border-border bg-card text-sm">
      <div className="border-b border-border px-4 py-3">
        <div className="flex flex-wrap items-center gap-2 text-base font-semibold">{e.nombre}
          <span className={cn("rounded px-1.5 text-[11px] font-medium", PILDORA[est.tono])}>{est.texto}</span>
        </div>
        <div className="text-xs text-muted-foreground">{[e.ip, e.zona, e.funcion].filter(Boolean).join(" · ")}</div>
      </div>
      {est.aviso && (
        <div role="alert" className="border-b border-critico/30 bg-critico/5 px-4 py-2 text-xs text-critico">
          <p className="font-semibold">{e.sin_acceso ? `${est.aviso.ataque ? "Posible ataque: " : ""}el MDR no tiene acceso a este equipo`
            : est.aviso.ataque ? "Posible ataque" : "La última contención en este equipo falló"}</p>
          <p>{[est.aviso.sub, e.sin_acceso ? "las contenciones escalan directamente" : e.operativo?.accion].filter(Boolean).join(" · ")}.{prueba ? " La prueba de conexión es anterior: vuelve a probar para confirmarlo." : ""}</p>
        </div>
      )}

      {pendiente && (
        <Seccion titulo="Alta pendiente">
          <p className="text-[13px]">Falta ejecutar su paquete de alta en el equipo, fijar su clave del host y probar. Hasta entonces el motor no lo ve.</p>
          <div className="mt-2 flex flex-wrap gap-2">
            {puede ? <>
              <Boton tono="pri" onClick={() => onAsistente({ equipo: e, paso: 3 })}>Ver el paquete de alta</Boton>
              <Boton onClick={() => onAsistente({ equipo: e, paso: 4 })}>Verificar y dar de alta</Boton>
              <Boton tono="dan" onClick={() => setQuitar(true)}>Quitar el alta</Boton>
            </> : <Bloqueado accion="Continuar el alta" motivo={motivoCorto(d)} />}
          </div>
        </Seccion>
      )}

      {sinFijar && (
        // Un equipo del perfil (p. ej. exportado por el asistente de red) al que el MDR aún no tiene acceso: el alta
        // guiada (papel → paquete → huella y prueba). Antes la ficha enseñaba primero «Fijar la clave del host», que
        // es el último paso, y el paquete estaba escondido en «Papel y reglas → Editar» (24/11).
        <Seccion titulo="Alta pendiente">
          <p className="text-[13px]">Está en el perfil, pero el MDR aún no tiene acceso: elige su papel, ejecuta su paquete de alta en el equipo, compara su huella y prueba la conexión.</p>
          <div className="mt-2 flex flex-wrap gap-2">
            {puede ? <Boton tono="pri" onClick={() => onAsistente({ equipo: e, paso: 2 })}>Dar de alta {e.nombre}</Boton>
              : <Bloqueado accion="Dar de alta" motivo={motivoCorto(d)} />}
          </div>
        </Seccion>
      )}

      {(est.id === "host_cambiada" || (host && host.presentada && !host.coincide && !pendiente && !!e.huella_fijada)) && (
        <Seccion titulo="Clave del host cambiada">
          <div className="space-y-2 rounded-md border border-critico/40 bg-critico/10 px-3 py-2.5 text-[13px]">
            <p><b className="text-critico">El equipo presenta una clave distinta de la fijada.</b> Puede ser una reinstalación legítima o alguien suplantando al equipo: compruébala por otro canal antes de aceptarla. Mientras tanto el conector no entra.</p>
            {host ? (
              <div className="grid grid-cols-[80px_1fr] gap-x-2 gap-y-0.5 text-xs">
                <span className="text-muted-foreground">Fijada</span><span className="font-mono text-muted-foreground line-through [overflow-wrap:anywhere]">{host.fijada ?? "ninguna"}</span>
                <span className="text-muted-foreground">Presenta</span><span className="font-mono text-critico [overflow-wrap:anywhere]">{host.presentada ?? "no responde"}</span>
              </div>
            ) : puede ? <Boton onClick={leer} disabled={ocupado !== null}>Leer la clave que presenta</Boton> : <Bloqueado accion="Leer la clave" motivo={motivoCorto(d)} />}
            {host?.presentada && !host.coincide && editable && (
              <Boton tono="dan" onClick={() => setConfirmar(true)} disabled={ocupado !== null}>Aceptar la nueva clave…</Boton>
            )}
          </div>
        </Seccion>
      )}

      {!e.protegido && !pendiente && (
        <Seccion titulo="Papel y reglas" extra={puede ? (
          <div className="flex items-center gap-1.5">
            <Boton className="h-6 px-2 text-xs" onClick={() => onAsistente({ equipo: e, paso: 2, abrirPrompt: true })}>
              <Sparkles className="size-3 text-primary" aria-hidden />Con prompt
            </Boton>
            <Boton className="h-6 px-2 text-xs" onClick={() => onAsistente({ equipo: e, paso: 2 })}>Editar</Boton>
          </div>
        ) : null}>
          <p className="text-[13px]">{e.papel
            ? <><b className="font-medium">{papelTexto(e, d.papeles)}</b>{e.servicios?.length ? ` · servicios: ${e.servicios.join(", ")}` : ""}{e.cuentas_cualquiera ? " · cuentas: cualquiera salvo las del sistema" : e.cuentas?.length ? ` · cuentas: ${e.cuentas.join(", ")}` : ""}</>
            : <span className="text-muted-foreground">Sin papel declarado: su envoltorio admite el catálogo entero. Declara su papel para reducirlo a lo que necesita.</span>}</p>
          <p className="mt-1 flex flex-wrap items-center gap-1.5 text-xs text-muted-foreground">
            <span>Backend:</span>
            <span className="rounded bg-muted px-1.5 py-0.5 font-mono text-[11px] text-foreground">
              {d.backends?.find((b) => b.id === e.backend)?.nombre ?? e.backend ?? "Linux · iptables"}
            </span>
            {e.transporte && <span className="rounded bg-muted px-1.5 py-0.5 font-mono text-[11px]">{e.transporte}</span>}
            {e.ttl_defecto_min ? <span className="rounded bg-primary/10 px-1.5 py-0.5 font-mono text-[11px] text-primary">TTL {e.ttl_defecto_min}m</span> : null}
            {e.reglas_triaje?.length ? <span className="rounded bg-primary/10 px-1.5 py-0.5 text-[11px] text-primary">{e.reglas_triaje.length} regla(s)</span> : null}
          </p>
          {(e.puertos_bloqueables?.length || e.puertos_protegidos?.length || e.origenes_protegidos?.length || e.servicios_protegidos?.length) ? (
            <div className="mt-1 flex flex-wrap gap-x-3 gap-y-0.5 text-[11.5px] text-muted-foreground">
              {e.puertos_bloqueables?.length ? <span>Puertos bloqueables: <code className="text-foreground">{e.puertos_bloqueables.join(", ")}</code></span> : null}
              {e.puertos_protegidos?.length ? <span>Puertos protegidos: <code className="text-foreground">{e.puertos_protegidos.join(", ")}</code></span> : null}
              {e.servicios_protegidos?.length ? <span>Servicios protegidos: <code className="text-foreground">{e.servicios_protegidos.join(", ")}</code></span> : null}
              {e.origenes_protegidos?.length ? <span>IPs protegidas: <code className="text-foreground">{e.origenes_protegidos.join(", ")}</code></span> : null}
            </div>
          ) : null}
          {e.reglas_triaje && e.reglas_triaje.length > 0 && (
            <details className="mt-1.5 text-[11.5px]">
              <summary className="cursor-pointer text-muted-foreground hover:text-foreground">Ver {e.reglas_triaje.length} regla(s) condicional(es) activa(s)</summary>
              <ul className="mt-1 space-y-0.5 rounded border border-border bg-muted/30 px-2.5 py-1.5 font-mono text-[11px]">
                {e.reglas_triaje.map((regla, idx) => (
                  <li key={idx}>
                    {idx + 1}. {regla.nombre}: puertos={regla.cuando.puertos === "*" ? "*" : regla.cuando.puertos.join(",")} ({regla.cuando.protocolo}) → <b>{regla.hacer.accion}</b>{regla.hacer.ttl_min ? ` (${regla.hacer.ttl_min}m)` : ""}
                  </li>
                ))}
              </ul>
            </details>
          )}
          <p className="mt-1.5 flex items-center gap-1.5 text-xs"><span className={cn("size-2 rounded-full", PUNTO[reg.tono])} /><span className={TEXTO[reg.tono]}>Reglas en el equipo: {reg.texto}</span>{reg.sub && <span className="text-muted-foreground">· {reg.sub}</span>}</p>
          {reglas && (reglas.sobran.length > 0 || reglas.faltan.length > 0) && (
            <div className="mt-2 space-y-2">
              {reglas.sobran.length > 0 && <p className="text-xs text-critico">El sudoers o el envoltorio del equipo permiten más de lo que su papel necesita: el conector puede hacer más de lo que debe.</p>}
              <Deriva sobran={reglas.sobran} faltan={reglas.faltan} />
              {puede && <Boton tono={reglas.sobran.length ? "pri" : "normal"} className="h-7 text-xs" onClick={() => onAsistente({ equipo: e, paso: 3 })}>Generar paquete de corrección</Boton>}
            </div>
          )}
          {e.papel && puede && <button type="button" onClick={() => setQuitar(true)} className="mt-1.5 text-xs text-muted-foreground hover:text-foreground">Quitar el papel (volver al catálogo completo)</button>}
        </Seccion>
      )}

      {e.protegido && e.motivo_protegido === "no_tocar" && (
        <Seccion titulo="Equipo protegido (no tocar)">
          <p className="text-[13px]">
            Marcado fuera de la cadena de contención en el perfil de red: el MDR no entra por SSH ni instala reglas locales en este equipo. Si sufre un ataque, la contención se aplica en su cortafuegos perimetral.
          </p>
          <p className="mt-1.5 text-xs text-muted-foreground">No requiere aprovisionamiento y no genera alertas en Estado de servicios.</p>
        </Seccion>
      )}

      {!pendiente && !(e.protegido && e.motivo_protegido === "no_tocar") && (
        <Seccion titulo="Cómo entra el conector" extra={cambiado && editable ? <span>cambios sin guardar</span> : null}>
          <div className="grid grid-cols-[100px_1fr] items-center gap-x-2.5 gap-y-1.5 text-[13px]">
            <span className="text-muted-foreground">Plano</span>
            <span>
              {d.transportes?.find((t) => t.id === (e.transporte ?? "ssh_clave"))?.nombre ?? "SSH con clave"}
              {e.transporte === "api_https" && e.conexion_api?.url ? (
                <span className="ml-1.5 font-mono text-xs text-muted-foreground">· {e.conexion_api.url} ({e.conexion_api.secreto_env})</span>
              ) : null}
            </span>
            <span className="text-muted-foreground">Dirección</span><span className="text-muted-foreground">{e.ip} · del perfil de red</span>
            <label htmlFor="cx-puerto" className="text-muted-foreground">Puerto</label>
            <input id="cx-puerto" inputMode="numeric" value={puerto} onChange={(x) => setPuerto(x.target.value.trim())} disabled={!editable}
              className={cn(campo, "w-24", !puertoOk && "border-critico")} />
            <label htmlFor="cx-usuario" className="text-muted-foreground">Usuario</label>
            <input id="cx-usuario" value={usuario} placeholder={`${defecto} (por defecto)`} onChange={(x) => setUsuario(x.target.value)} disabled={!editable}
              className={cn(campo, "w-44")} />
            <span className="text-muted-foreground">Clave</span>
            <span className="text-muted-foreground">la del conector{d.clave ? ` (${d.clave.tipo ?? ""} · ${corta(d.clave.huella)})` : ""}</span>
          </div>
        </Seccion>
      )}

      {!sinFijar && !(e.protegido && e.motivo_protegido === "no_tocar") && <Seccion titulo="Clave del host fijada" extra={!e.protegido && e.huella_fijada && (puede ? <Boton className="h-6 px-2 text-xs" onClick={leer} disabled={ocupado !== null}>Volver a leer del equipo</Boton> : null)}>
        <p className="font-mono text-xs [overflow-wrap:anywhere]">{e.huella_fijada ?? <span className="font-sans text-aviso">sin fijar{pendiente ? ": se fija al verificar el alta" : ": dalo de alta desde «Añadir equipo» o ejecuta su paquete"}</span>}</p>
        {host?.coincide && <p className="mt-1 text-xs text-ok">El equipo presenta la misma clave que la fijada.</p>}
        <p className="mt-1 text-xs text-muted-foreground">El conector rechaza la conexión si el equipo presenta otra clave. Cambiarla exige confirmarla aquí.</p>
      </Seccion>}

      {!e.protegido && !pendiente && puede && (
        <Seccion titulo="Maniobras rápidas">
          <details>
            <summary className="flex cursor-pointer items-center gap-1.5 text-xs font-medium text-foreground">
              <ShieldAlert className="size-3.5 text-primary" aria-hidden />
              Bloquear o liberar IP, puerto TCP/UDP o servicio en {e.nombre}
            </summary>
            <div className="mt-2.5 space-y-2 text-xs">
              <div className="grid gap-2 sm:grid-cols-2">
                <label className="flex flex-col gap-1">
                  <span className="text-muted-foreground">Maniobra</span>
                  <select aria-label="Maniobra a ejecutar" className={campo} value={opMan} onChange={(x) => setOpMan(x.target.value as OperacionManiobra)}>
                    {MANIOBRAS.map((m) => <option key={m.id} value={m.id}>{m.t}</option>)}
                  </select>
                </label>
                {manInfo.necesitaIp && (
                  <label className="flex flex-col gap-1">
                    <span className="text-muted-foreground">IP objetivo</span>
                    <input aria-label="IP objetivo de maniobra" className={cn(campo, "font-mono")} value={manIp} placeholder="203.0.113.50" onChange={(x) => setManIp(x.target.value.trim())} />
                  </label>
                )}
                {manInfo.necesitaPuerto && (
                  <label className="flex flex-col gap-1">
                    <span className="text-muted-foreground">Puerto objetivo</span>
                    <input aria-label="Puerto de maniobra" inputMode="numeric" className={cn(campo, "font-mono")} value={manPuerto} placeholder="80" onChange={(x) => setManPuerto(x.target.value.replace(/[^\d]/g, ""))} />
                  </label>
                )}
                {manInfo.necesitaProto && (
                  <label className="flex flex-col gap-1">
                    <span className="text-muted-foreground">Protocolo</span>
                    <select aria-label="Protocolo de maniobra" className={campo} value={manProto} onChange={(x) => setManProto(x.target.value as "tcp" | "udp")}>
                      <option value="tcp">TCP</option><option value="udp">UDP</option>
                    </select>
                  </label>
                )}
                {manInfo.necesitaServicio && (
                  <label className="flex flex-col gap-1">
                    <span className="text-muted-foreground">Servicio autorizado</span>
                    <input aria-label="Servicio de maniobra" className={cn(campo, "font-mono")} value={manServicio} placeholder="nginx" onChange={(x) => setManServicio(x.target.value.trim())} />
                  </label>
                )}
                {manInfo.esBloqueo && (
                  <label className="flex flex-col gap-1">
                    <span className="text-muted-foreground">TTL auto-liberación (min, opc.)</span>
                    <input aria-label="TTL de maniobra" inputMode="numeric" className={cn(campo, "font-mono")} value={manTtl} placeholder="30" onChange={(x) => setManTtl(x.target.value.replace(/[^\d]/g, ""))} />
                  </label>
                )}
              </div>
              <label className="flex flex-col gap-1">
                <span className="text-muted-foreground">Motivo (obligatorio para la traza SHA-256)</span>
                <input aria-label="Motivo de la maniobra" className={campo} value={manMotivo} placeholder="Ej.: Mitigación puntual de ataque web en puerto 80" onChange={(x) => setManMotivo(x.target.value)} />
              </label>
              <div className="flex justify-end">
                <Boton tono="pri" className="h-7 text-xs" disabled={!manListo || ejecutandoMan} onClick={() => setConfirmarMan(true)}>
                  {ejecutandoMan ? "Ejecutando…" : `${manInfo.t}…`}
                </Boton>
              </div>
            </div>
          </details>
        </Seccion>
      )}

      {!pendiente && !(e.protegido && e.motivo_protegido === "no_tocar") && (
        <Seccion titulo="Prueba de conexión" extra={prueba?.en ? <span>{fecha(prueba.en)} · {prueba.usuario}@:{prueba.puerto}{prueba.por ? ` · ${prueba.por}` : ""}</span> : null}>
          {prueba ? <Pasos p={prueba} /> : <p className="text-xs text-muted-foreground">Aún no se ha probado.</p>}
        </Seccion>
      )}

      {cambiosEquipo.length > 0 && (
        <Seccion titulo="Registro">
          <ul className="space-y-1 text-xs">
            {cambiosEquipo.slice(0, 6).map((c, i) => (
              <li key={i} className="grid grid-cols-[96px_1fr] gap-2">
                <span className="font-mono text-[11px] text-muted-foreground">{fecha(c.timestamp)}</span>
                <span>{TEXTO_CAMBIO[c.dimension] ?? c.dimension}{c.dimension === "prueba" && c.despues && typeof c.despues === "object" ? `: ${(c.despues as { estado?: string }).estado}` : ""} · {c.operador ?? "—"}</span>
              </li>
            ))}
          </ul>
        </Seccion>
      )}

      {!e.protegido && !pendiente && (
        <div className="space-y-2 bg-muted px-4 py-3">
          {puede ? (
            <div className="flex flex-wrap gap-2">
              {/* Sin cambios, un solo botón: la prueba de siempre. Con un puerto o usuario nuevos, probarlos y guardarlos
                  (o solo probarlos). Antes la primera prueba era «Probar sin guardar» y no se encontraba (24/11). */}
              {cambiado ? <>
                <Boton tono="pri" onClick={guardar} disabled={!puertoOk || ocupado !== null}>{ocupado === "guardar" ? "Probando…" : "Probar y guardar"}</Boton>
                <Boton onClick={probar} disabled={!puertoOk || ocupado !== null}>{ocupado === "probar" ? "Probando…" : "Probar sin guardar"}</Boton>
                <Boton onClick={() => { setPuerto(String(e.puerto)); setUsuario("") }} disabled={ocupado !== null}>Descartar</Boton>
              </> : <Boton tono="pri" onClick={probar} disabled={ocupado !== null}>{ocupado === "probar" ? "Probando…" : "Probar la conexión"}</Boton>}
            </div>
          ) : <Bloqueado accion="Probar y cambiar ajustes" motivo={motivoCorto(d)} />}
          {puede && <p className="text-[11.5px] text-muted-foreground">{cambiado ? "Se guarda solo si la prueba pasa. " : ""}Cada prueba y cada cambio quedan en el registro con tu operador.</p>}
        </div>
      )}

      <AlertDialog open={confirmar} onOpenChange={(o) => { if (!o) setConfirmar(false) }}
        title={`¿Aceptar la nueva clave del host de ${e.nombre}?`}
        description="Solo si has comprobado por otro canal que el equipo es el legítimo. El conector volverá a entrar con esta clave."
        confirmLabel="Aceptar la nueva clave" onConfirm={() => aceptar(true)}>
        <p className="font-mono text-xs [overflow-wrap:anywhere]">{host?.presentada}</p>
      </AlertDialog>
      <AlertDialog open={quitar} onOpenChange={(o) => { if (!o) setQuitar(false) }}
        title={pendiente ? `¿Quitar el alta pendiente de ${e.nombre}?` : `¿Quitar el papel de ${e.nombre}?`}
        description={pendiente ? "Se borra del inventario operativo. Si ya ejecutaste su paquete, el usuario del conector sigue en el equipo." : "Vuelve al catálogo completo: el motor podrá proponerle cualquier acción y la prueba comparará con el catálogo entero."}
        confirmLabel={pendiente ? "Quitar el alta" : "Quitar el papel"} onConfirm={quitarInv} />
      <AlertDialog open={confirmarMan} onOpenChange={(o) => { if (!o) setConfirmarMan(false) }}
        title={`¿Ejecutar «${manInfo.t}» en ${e.nombre}?`}
        description={`Se ejecutará a través de mdr-accion respetando las protecciones del equipo y quedará firmado en la traza SHA-256 con el motivo: «${manMotivo.trim()}».`}
        confirmLabel={`Confirmar: ${manInfo.t}`} onConfirm={lanzarManiobra} />
    </section>
  )
}

export function Conectividad() {
  const toast = useToast()
  const [d, setD] = useState<Datos | Fallo | undefined>()
  const [sel, setSel] = useState<string | null>(null)
  const [defecto, setDefecto] = useState<string | null>(null)
  const [asistente, setAsistente] = useState<Asistente>(null)
  const [rotar, setRotar] = useState(false)
  const [probando, setProbando] = useState<string | null>(null)
  const [tipoClave, setTipoClave] = useState<"ed25519" | "rsa">("ed25519")
  const [generando, setGenerando] = useState(false)
  const recargar = async () => {
    const r = await getConectividad()
    setD(r)
  }
  useEffect(() => {
    let vivo = true
    const pedir = () => getConectividad().then((r) => { if (vivo) setD(r) })
    pedir()
    const id = setInterval(pedir, 30000)
    return () => { vivo = false; clearInterval(id) }
  }, [])

  if (!d) return <Cargando />
  if ("error" in d) return <SinConexion causa={d.causa} />
  const r = resumenConectividad(d.equipos)
  const puede = d.permisos?.probar ?? d.editable
  const motivo = d.permisos?.motivo ?? d.motivo_no_editable
  const sesion = sesionActual()
  const franja = franjaPermisos(puede, motivo, sesion?.modo ?? null, operadorActual(), !!d.permisos?.generar_clave)
  const elegido = d.equipos.find((e) => e.nombre === sel) ?? d.equipos.find((e) => !e.protegido) ?? d.equipos[0]
  const valorDefecto = defecto ?? d.usuario_defecto ?? ""
  const modoNombre = MODOS.find((m) => m.id === d.modo)?.nombre ?? (d.modo === "sin_configurar" ? "sin configurar" : d.modo)
  const contenibles = d.equipos.filter((e) => !e.protegido && e.alta !== "pendiente" && e.huella_fijada)
  const copiar = async () => {
    try { await navigator.clipboard.writeText(d.clave?.publica ?? ""); toast({ type: "success", title: "Clave pública copiada" }) }
    catch { toast({ type: "error", title: "El navegador no permitió copiar" }) }
  }
  const guardarDefecto = async () => {
    const res = await guardarUsuarioDefecto(valorDefecto.trim() || null)
    if (res.status === 200) { toast({ type: "success", title: "Usuario por defecto guardado" }); setDefecto(null) }
    else toast({ type: "error", title: "No se guardó", description: String(res.datos.error ?? `HTTP ${res.status}`) })
    recargar()
  }
  async function generar() {
    setGenerando(true)
    const res = await generarClaveConector(tipoClave)
    setGenerando(false)
    if (res.status === 200) toast({ type: "success", title: "Clave del conector generada", description: "Copia su clave pública o sigue con el papel y el paquete de cada equipo." })
    else toast({ type: "error", title: "No se generó", description: String(res.datos.error ?? `HTTP ${res.status}`) })
    recargar()
  }
  async function probarTodos() {
    let fallos = 0
    for (const e of contenibles) {
      setProbando(e.nombre)
      const res = await probarEquipo(e.nombre)
      if (res.status !== 200 || !(res.datos as { ok?: boolean }).ok) fallos += 1
    }
    await recargar()
    setProbando(null)
    toast({ type: fallos ? "error" : "success", title: fallos ? `${fallos} de ${contenibles.length} equipos con problemas` : `Los ${contenibles.length} equipos verificados` })
  }

  return (
    <div className="space-y-3">
      <div role="status" className={cn("flex gap-2.5 rounded-lg border px-3.5 py-2.5 text-[13px]",
        franja.tono === "ok" ? "border-ok/35 bg-ok/8" : "border-aviso/35 bg-aviso/10")}>
        <span className={cn("font-bold", franja.tono === "ok" ? "text-ok" : "text-aviso")}>{franja.tono === "ok" ? "✓" : "!"}</span>
        <span><b className="font-semibold">{franja.titulo}</b> {franja.texto}</span>
      </div>

      <div className="flex flex-wrap items-center gap-2">
        {puede ? <>
          <Boton tono="pri" onClick={() => setAsistente({ equipo: null })}>+ Añadir equipo</Boton>
          <Boton onClick={() => setRotar(true)}>{d.rotacion ? "Rotación de la clave en curso…" : "Rotar la clave del conector…"}</Boton>
          <Boton onClick={probarTodos} disabled={!!probando || !contenibles.length}>{probando ? `Probando ${probando}…` : "Probar todos"}</Boton>
        </> : <Bloqueado accion="Añadir equipos, rotar la clave y probar" motivo={motivoCorto(d)} />}
        <span className="ml-auto text-xs text-muted-foreground">Modo del conector: <b className="font-medium text-foreground">{modoNombre}</b>{d.nodo_gestion ? <> · <span className="font-mono">{d.nodo_gestion}</span></> : null} · se elige al arrancar el daemon</span>
      </div>

      {/* el conector, global */}
      <div className="overflow-hidden rounded-lg border border-border bg-card text-sm">
        <div className="grid lg:grid-cols-[1.2fr_1fr]">
          <div className="space-y-1.5 border-b border-border px-4 py-3 lg:border-b-0 lg:border-r">
            <div className="text-[11px] text-muted-foreground">Clave del conector{d.clave?.tipo ? ` (${d.clave.tipo.toLowerCase()})` : ""}</div>
            {d.clave ? <p className="font-mono text-xs [overflow-wrap:anywhere]">{d.clave.huella}</p>
              : d.falta_clave ? (
                <div className="space-y-2 text-xs">
                  <p className="font-medium text-critico">No hay clave del conector: sin ella no entra en ningún equipo ni contiene.</p>
                  {d.permisos?.generar_clave ? <>
                    <div className="flex flex-wrap gap-3" role="radiogroup" aria-label="Tipo de clave">
                      <label className="flex items-center gap-1.5"><input type="radio" name="tipo-clave" className="accent-primary" checked={tipoClave === "ed25519"} onChange={() => setTipoClave("ed25519")} />ed25519 (recomendada)</label>
                      <label className="flex items-center gap-1.5"><input type="radio" name="tipo-clave" className="accent-primary" checked={tipoClave === "rsa"} onChange={() => setTipoClave("rsa")} />RSA 3072 (equipos con OpenSSH antiguo)</label>
                    </div>
                    <Boton tono="pri" onClick={generar} disabled={generando}>{generando ? "Generando…" : "Generar la clave del conector"}</Boton>
                    <p className="text-muted-foreground">La privada se crea y se queda donde vive el conector{d.nodo_gestion ? <> (<span className="font-mono">{d.nodo_gestion}</span>)</> : ""}; aquí solo llega la pública.</p>
                  </> : <Bloqueado accion="Generar la clave" motivo={MOTIVO_CORTO} />}
                </div>)
              : <p className="text-xs text-muted-foreground">{d.modo === "sin_configurar" ? <span className="font-medium text-critico">Sin configurar: no se alcanza el nodo de gestión ({d.nodo_gestion ?? "TRIAJE_NODO_GESTION"}).</span> : "No disponible en este modo."}</p>}
            <div className="flex flex-wrap items-center gap-1.5">
              <Boton className="h-6 px-2 text-xs" onClick={copiar} disabled={!d.clave?.publica}>Copiar clave pública</Boton>
              <span className="text-xs text-muted-foreground">vive en <span className="font-mono">{d.ruta_clave}</span>{d.rotacion ? " · hay una rotación en curso" : ""}</span>
            </div>
          </div>
          <div className="space-y-1.5 px-4 py-3">
            <label htmlFor="cx-defecto" className="text-[11px] text-muted-foreground">Usuario por defecto en los equipos</label>
            <div className="flex flex-wrap items-center gap-1.5">
              <input id="cx-defecto" value={valorDefecto} placeholder={d.usuario_entorno} onChange={(x) => setDefecto(x.target.value)} disabled={!puede}
                className="h-[30px] w-40 rounded-[7px] border border-border bg-card px-2.5 text-[13px] outline-none focus:border-ring disabled:bg-muted disabled:text-muted-foreground" />
              {puede && defecto !== null && defecto !== (d.usuario_defecto ?? "") && <Boton tono="pri" className="h-[30px]" onClick={guardarDefecto}>Guardar</Boton>}
              {!puede && <Bloqueado accion="Cambiarlo" motivo={motivoCorto(d)} />}
            </div>
            <p className="text-xs text-muted-foreground">Sin contraseña, solo clave, y sudo limitado al papel de cada equipo.</p>
          </div>
        </div>
        <div className="grid grid-cols-2 border-t border-border sm:grid-cols-[repeat(4,minmax(0,1fr))_auto]">
          {([["Equipos contenibles", r.contenibles, ""], ["Conexión verificada", r.verificadas, "text-ok"],
             ["Clave del host cambiada", r.hostCambiada, r.hostCambiada ? "text-critico" : ""], ["Sin aprovisionar", r.sinAprovisionar, r.sinAprovisionar ? "text-aviso" : ""]] as const).map(([k, v, cls]) => (
            <div key={k} className="border-r border-border px-4 py-2 last:border-r-0">
              <div className="text-[11px] text-muted-foreground">{k}</div>
              <div className={cn("text-lg font-semibold tabular-nums", cls)}>{v}</div>
            </div>
          ))}
          <div className="flex items-center px-4"><Boton className="h-7 text-xs" onClick={recargar}><RefreshCw className="size-3.5" />Actualizar</Boton></div>
        </div>
      </div>

      <div className="grid items-start gap-3.5 lg:grid-cols-[minmax(0,1.35fr)_minmax(370px,1fr)]">
        <div className="overflow-x-auto rounded-lg border border-border bg-card">
          <table className="w-full text-[13px]">
            <thead>
              <tr className="bg-muted text-left text-[11.5px] text-muted-foreground">
                <th className="px-3 py-2 font-medium">Equipo</th><th className="px-3 py-2 font-medium">Papel</th><th className="px-3 py-2 font-medium">Conexión</th>
                <th className="px-3 py-2 font-medium">Reglas en el equipo</th><th className="px-3 py-2 font-medium">Clave del host</th>
              </tr>
            </thead>
            <tbody>
              {d.equipos.map((e) => {
                const est = estadoEquipo(e)
                const reg = reglasDe(e)
                const activo = elegido?.nombre === e.nombre
                return (
                  <tr key={e.nombre} data-equipo={e.nombre} onClick={() => setSel(e.nombre)}
                    className={cn("cursor-pointer border-t border-border hover:bg-muted/50", activo && "bg-primary/10 shadow-[inset_3px_0_0_var(--primary)]",
                      (est.tono === "critico" || reg.tono === "critico") && !activo && "bg-critico/5")}>
                    <td className="px-3 py-2"><button type="button" className="text-left font-semibold whitespace-nowrap" aria-label={`Ver ${e.nombre}`}>{e.nombre}</button>
                      <span className="block text-[11.5px] text-muted-foreground">{[e.ip, e.zona].filter(Boolean).join(" · ")}</span></td>
                    {e.protegido ? (
                      <td colSpan={4} className="px-3 py-2 text-xs text-muted-foreground">
                        {e.motivo_protegido === "no_tocar" ? (
                          <span className="inline-flex flex-wrap items-center gap-2">
                            <span className="rounded bg-primary/10 px-1.5 py-0.5 text-[11px] font-medium text-primary">Protegido · no tocar</span>
                            <span>Fuera de la cadena SSH: la contención actúa en el cortafuegos perimetral.</span>
                          </span>
                        ) : "Canal de gestión del MDR: no se contiene ni se configura desde aquí."}
                      </td>
                    ) : <>
                      <td className="px-3 py-2">{papelTexto(e, d.papeles) ?? <span className="text-muted-foreground">sin papel</span>}
                        {e.backend && e.backend !== "linux_iptables" && (
                          <span className="ml-1.5 rounded bg-muted px-1 py-0.5 font-mono text-[10.5px] text-muted-foreground">{e.backend.replace("linux_", "")}</span>
                        )}
                        {(e.servicios?.length || e.cuentas?.length || e.cuentas_cualquiera) ? <span className="block text-[11.5px] text-muted-foreground">{[...(e.servicios ?? []), ...(e.cuentas_cualquiera ? ["cualquier cuenta"] : (e.cuentas ?? []).map((c) => `cuenta ${c}`))].join(" · ")}</span> : null}</td>
                      <td className="px-3 py-2">{est.aviso && <span className="mb-0.5 flex items-center gap-1.5 text-[11.5px] font-semibold whitespace-nowrap text-critico" title={est.aviso.sub}>
                          <TriangleAlert className="size-3" aria-hidden />{est.aviso.texto}</span>}
                        <span className={cn("inline-flex items-center gap-1.5 font-medium whitespace-nowrap", TEXTO[est.tono])}>
                        <span className={cn("size-2 rounded-full", PUNTO[est.tono])} />{est.texto}</span>
                        <span className="block text-[11.5px] text-muted-foreground">{est.sub}</span></td>
                      <td className="px-3 py-2"><span className={cn("rounded px-1.5 text-[11px] font-medium", PILDORA[reg.tono])}>{reg.texto}</span>
                        {reg.sub && <span className="block text-[11.5px] text-muted-foreground">{reg.sub}</span>}</td>
                      <td className="px-3 py-2 font-mono text-xs">{corta(e.huella_fijada) ?? <span className="font-sans text-muted-foreground">sin fijar</span>}</td>
                    </>}
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>
        {elegido ? <Inspector key={`${elegido.nombre}:${elegido.puerto}:${elegido.usuario}:${elegido.alta}:${elegido.ultima_prueba?.en}`} d={d} e={elegido} onCambio={recargar} onAsistente={setAsistente} />
          : <div className="rounded-lg border border-dashed border-border bg-card px-4 py-5 text-sm text-muted-foreground">El perfil no declara equipos con IP.</div>}
      </div>

      {asistente && <AltaEquipo d={d} equipo={asistente.equipo} pasoInicial={asistente.paso} abrirPrompt={asistente.abrirPrompt} onCerrar={() => setAsistente(null)} onCambio={recargar} />}
      {rotar && <RotacionClave d={d} onCerrar={() => setRotar(false)} onCambio={recargar} />}
    </div>
  )
}
