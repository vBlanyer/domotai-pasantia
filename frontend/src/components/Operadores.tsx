import { useCallback, useEffect, useState, type FormEvent } from "react"
import { Check, Copy, KeyRound, Plus, RefreshCw, ShieldAlert, UserCheck, UserPlus, UserX } from "lucide-react"
import {
  actualizarOperador, crearOperador, emitirTokenOperador, getOperadores, revocarTokenOperador,
  type OperadorGestion, type RolOperador, type TokenEmitido,
} from "@/api"
import { cn } from "@/lib/utils"

const ETIQUETA_ROL: Record<RolOperador, string> = {
  admin: "Administrador",
  operador: "Operador SOC",
  analista: "Analista (solo lectura)",
}

const DESCRIPCION_ROL: Record<RolOperador, string> = {
  admin: "Acceso completo: contenciones, políticas, conectividad y gestión de operadores.",
  operador: "Operación diaria: aprobar/rechazar, revertir contenciones, pausa, watchlist y casos.",
  analista: "Solo lectura: investigar alertas, verificar trazas y consultar el Asistente IA.",
}

function fmtFecha(iso: string | null): string {
  if (!iso) return "—"
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return iso
  return d.toLocaleString("es", { day: "2-digit", month: "2-digit", year: "numeric", hour: "2-digit", minute: "2-digit" })
}

function PillEstadoToken({ estado }: { estado: "activo" | "revocado" | "expirado" }) {
  return (
    <span className={cn(
      "inline-flex items-center rounded px-1.5 py-0.5 text-[11px] font-medium",
      estado === "activo" ? "bg-ok/15 text-ok"
        : estado === "expirado" ? "bg-aviso/15 text-aviso"
          : "bg-muted text-muted-foreground",
    )}>
      {estado}
    </span>
  )
}

export function Operadores() {
  const [lista, setLista] = useState<OperadorGestion[] | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [cargando, setCargando] = useState(true)
  const [ocupado, setOcupado] = useState(false)

  // Token recién emitido (se muestra UNA sola vez)
  const [emitido, setEmitido] = useState<TokenEmitido | null>(null)
  const [copiado, setCopiado] = useState(false)

  // Formulario de alta de operador
  const [mostrarAlta, setMostrarAlta] = useState(false)
  const [nombre, setNombre] = useState("")
  const [rol, setRol] = useState<RolOperador>("operador")
  const [etiqueta, setEtiqueta] = useState("principal")
  const [dias, setDias] = useState("90")

  // Mini-formulario de rotación de token para un operador concreto
  const [rotandoId, setRotandoId] = useState<number | null>(null)
  const [rotEtiqueta, setRotEtiqueta] = useState("rotacion")
  const [rotDias, setRotDias] = useState("90")

  const recargar = useCallback(async () => {
    setCargando(true)
    const r = await getOperadores()
    setCargando(false)
    if ("error" in r) {
      setError(r.error)
      return
    }
    setError(null)
    setLista(r.operadores)
  }, [])

  useEffect(() => { void recargar() }, [recargar])

  const copiarToken = async () => {
    if (!emitido) return
    try {
      await navigator.clipboard.writeText(emitido.token.token_plano)
      setCopiado(true)
      setTimeout(() => setCopiado(false), 2000)
    } catch { /* sin portapapeles */ }
  }

  const onAlta = async (e: FormEvent) => {
    e.preventDefault()
    if (!nombre.trim() || ocupado) return
    setOcupado(true)
    setError(null)
    try {
      const res = await crearOperador({
        nombre: nombre.trim(),
        rol,
        etiqueta: etiqueta.trim() || "principal",
        dias: dias ? Number(dias) : null,
      })
      setEmitido(res)
      setCopiado(false)
      setNombre("")
      setEtiqueta("principal")
      setMostrarAlta(false)
      await recargar()
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err))
    } finally {
      setOcupado(false)
    }
  }

  const onEmitirToken = async (e: FormEvent, opId: number) => {
    e.preventDefault()
    if (ocupado) return
    setOcupado(true)
    setError(null)
    try {
      const res = await emitirTokenOperador({
        operador_id: opId,
        etiqueta: rotEtiqueta.trim() || "rotacion",
        dias: rotDias ? Number(rotDias) : null,
      })
      setEmitido(res)
      setCopiado(false)
      setRotandoId(null)
      setRotEtiqueta("rotacion")
      await recargar()
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err))
    } finally {
      setOcupado(false)
    }
  }

  const onRevocar = async (tokenId: number) => {
    if (ocupado) return
    setOcupado(true)
    setError(null)
    try {
      await revocarTokenOperador(tokenId)
      await recargar()
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err))
    } finally {
      setOcupado(false)
    }
  }

  const onCambiarRol = async (opId: number, nuevoRol: RolOperador) => {
    if (ocupado) return
    setOcupado(true)
    setError(null)
    try {
      await actualizarOperador({ operador_id: opId, rol: nuevoRol })
      await recargar()
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err))
    } finally {
      setOcupado(false)
    }
  }

  const onToggleActivo = async (op: OperadorGestion) => {
    if (ocupado) return
    setOcupado(true)
    setError(null)
    try {
      await actualizarOperador({ operador_id: op.id, activo: !op.activo })
      await recargar()
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err))
    } finally {
      setOcupado(false)
    }
  }

  const ops = lista ?? []
  const activos = ops.filter((o) => o.activo).length
  const tokensActivos = ops.reduce((acc, o) => acc + o.tokens.filter((t) => t.estado === "activo").length, 0)

  return (
    <div className="mx-auto max-w-5xl space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <p className="text-sm text-muted-foreground">
            Control de acceso unificado en base de datos. Cada operador se autentica con su token personal (hash SHA-256) y opera según su rol RBAC.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => void recargar()}
            disabled={cargando}
            className="inline-flex h-9 items-center gap-1.5 rounded-md border border-border bg-card px-3 text-sm font-medium hover:bg-muted disabled:opacity-50"
          >
            <RefreshCw className={cn("size-3.5", cargando && "animate-spin")} />
            Actualizar
          </button>
          <button
            type="button"
            onClick={() => setMostrarAlta((v) => !v)}
            className="inline-flex h-9 items-center gap-1.5 rounded-md bg-primary px-3.5 text-sm font-semibold text-primary-foreground hover:bg-primary/90"
          >
            <UserPlus className="size-4" />
            Nuevo operador
          </button>
        </div>
      </div>

      {/* KPIs */}
      <div className="grid gap-3 sm:grid-cols-3">
        <div className="rounded-lg border border-border bg-card px-4 py-3">
          <div className="text-xs text-muted-foreground">Operadores activos</div>
          <div className="mt-1 text-2xl font-semibold tabular-nums">{activos} <span className="text-sm font-normal text-muted-foreground">/ {ops.length}</span></div>
        </div>
        <div className="rounded-lg border border-border bg-card px-4 py-3">
          <div className="text-xs text-muted-foreground">Tokens activos</div>
          <div className="mt-1 text-2xl font-semibold tabular-nums">{tokensActivos}</div>
        </div>
        <div className="rounded-lg border border-border bg-card px-4 py-3">
          <div className="text-xs text-muted-foreground">Administradores activos</div>
          <div className="mt-1 text-2xl font-semibold tabular-nums">{ops.filter((o) => o.activo && o.rol === "admin").length}</div>
        </div>
      </div>

      {/* Error */}
      {error && (
        <div role="alert" className="flex items-start gap-2.5 rounded-lg border border-critico/40 bg-critico/10 px-4 py-3 text-sm text-critico">
          <ShieldAlert className="mt-0.5 size-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {/* Token recién emitido (se muestra una única vez) */}
      {emitido && (
        <div role="status" className="space-y-3 rounded-lg border border-primary/40 bg-primary/8 p-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-sm font-semibold">
              <KeyRound className="size-4 text-primary" />
              Token emitido para {emitido.operador.nombre} ({ETIQUETA_ROL[emitido.operador.rol]})
            </div>
            <button type="button" onClick={() => setEmitido(null)} className="text-xs text-muted-foreground hover:text-foreground">
              Ocultar
            </button>
          </div>
          <p className="text-xs text-muted-foreground">
            Copia y entrega este token ahora: en la base de datos solo se almacena su huella SHA-256 y no volverá a mostrarse.
          </p>
          <div className="flex flex-wrap items-center gap-2">
            <code className="flex-1 select-all break-all rounded-md border border-border bg-card px-3 py-2 font-mono text-xs">
              {emitido.token.token_plano}
            </code>
            <button
              type="button"
              onClick={() => void copiarToken()}
              className="inline-flex h-9 items-center gap-1.5 rounded-md bg-primary px-3 text-xs font-semibold text-primary-foreground hover:bg-primary/90"
            >
              {copiado ? <Check className="size-3.5" /> : <Copy className="size-3.5" />}
              {copiado ? "Copiado" : "Copiar token"}
            </button>
          </div>
        </div>
      )}

      {/* Formulario de alta */}
      {mostrarAlta && (
        <form onSubmit={onAlta} className="space-y-4 rounded-lg border border-border bg-card p-5">
          <div className="text-sm font-semibold">Crear nuevo operador y emitir su primer token</div>
          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
            <label className="flex flex-col gap-1 text-xs font-medium">
              Nombre del operador
              <input
                value={nombre}
                onChange={(e) => setNombre(e.target.value)}
                required
                maxLength={80}
                placeholder="ej. ana.gomez"
                className="h-9 rounded-md border border-border bg-background px-3 text-sm font-normal outline-none focus:border-primary"
              />
            </label>
            <label className="flex flex-col gap-1 text-xs font-medium">
              Rol RBAC
              <select
                value={rol}
                onChange={(e) => setRol(e.target.value as RolOperador)}
                className="h-9 rounded-md border border-border bg-background px-2.5 text-sm font-normal outline-none focus:border-primary"
              >
                <option value="analista">Analista (solo lectura)</option>
                <option value="operador">Operador SOC</option>
                <option value="admin">Administrador</option>
              </select>
            </label>
            <label className="flex flex-col gap-1 text-xs font-medium">
              Etiqueta del token
              <input
                value={etiqueta}
                onChange={(e) => setEtiqueta(e.target.value)}
                maxLength={60}
                placeholder="principal"
                className="h-9 rounded-md border border-border bg-background px-3 text-sm font-normal outline-none focus:border-primary"
              />
            </label>
            <label className="flex flex-col gap-1 text-xs font-medium">
              Vigencia
              <select
                value={dias}
                onChange={(e) => setDias(e.target.value)}
                className="h-9 rounded-md border border-border bg-background px-2.5 text-sm font-normal outline-none focus:border-primary"
              >
                <option value="30">30 días</option>
                <option value="90">90 días</option>
                <option value="365">365 días</option>
                <option value="">Sin caducidad</option>
              </select>
            </label>
          </div>
          <p className="text-xs text-muted-foreground">{DESCRIPCION_ROL[rol]}</p>
          <div className="flex justify-end gap-2">
            <button type="button" onClick={() => setMostrarAlta(false)} className="h-9 rounded-md border border-border px-3 text-sm hover:bg-muted">
              Cancelar
            </button>
            <button type="submit" disabled={!nombre.trim() || ocupado} className="h-9 rounded-md bg-primary px-4 text-sm font-semibold text-primary-foreground hover:bg-primary/90 disabled:opacity-50">
              Crear y generar token
            </button>
          </div>
        </form>
      )}

      {/* Lista de operadores */}
      {cargando && lista === null ? (
        <div className="rounded-lg border border-border bg-card p-8 text-center text-sm text-muted-foreground">Cargando operadores…</div>
      ) : ops.length === 0 ? (
        <div className="rounded-lg border border-border bg-card p-8 text-center text-sm text-muted-foreground">
          No hay operadores registrados.
        </div>
      ) : (
        <div className="space-y-4">
          {ops.map((op) => (
            <div key={op.id} className={cn("rounded-lg border border-border bg-card p-4", !op.activo && "opacity-75")}>
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex items-center gap-2.5">
                  <span className="text-base font-semibold">{op.nombre}</span>
                  <span className={cn(
                    "rounded px-1.5 py-0.5 text-[11px] font-medium",
                    op.activo ? "bg-ok/15 text-ok" : "bg-muted text-muted-foreground",
                  )}>
                    {op.activo ? "activo" : "inactivo"}
                  </span>
                  <span className="text-xs text-muted-foreground">Alta: {fmtFecha(op.creado_en)}</span>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <select
                    aria-label={`Rol de ${op.nombre}`}
                    value={op.rol}
                    disabled={ocupado}
                    onChange={(e) => void onCambiarRol(op.id, e.target.value as RolOperador)}
                    className="h-8 rounded-md border border-border bg-background px-2 text-xs font-medium outline-none focus:border-primary"
                  >
                    <option value="analista">Analista (solo lectura)</option>
                    <option value="operador">Operador SOC</option>
                    <option value="admin">Administrador</option>
                  </select>
                  {op.activo && (
                    <button
                      type="button"
                      onClick={() => setRotandoId(rotandoId === op.id ? null : op.id)}
                      className="inline-flex h-8 items-center gap-1 rounded-md border border-border px-2.5 text-xs font-medium hover:bg-muted"
                    >
                      <Plus className="size-3.5" />
                      Nuevo token
                    </button>
                  )}
                  <button
                    type="button"
                    disabled={ocupado}
                    onClick={() => void onToggleActivo(op)}
                    className={cn(
                      "inline-flex h-8 items-center gap-1 rounded-md border px-2.5 text-xs font-medium disabled:opacity-50",
                      op.activo
                        ? "border-critico/35 text-critico hover:bg-critico/10"
                        : "border-ok/35 text-ok hover:bg-ok/10",
                    )}
                  >
                    {op.activo ? <><UserX className="size-3.5" />Desactivar</> : <><UserCheck className="size-3.5" />Reactivar</>}
                  </button>
                </div>
              </div>

              {/* Formulario inline para emitir otro token (rotación sin corte) */}
              {rotandoId === op.id && (
                <form onSubmit={(e) => void onEmitirToken(e, op.id)} className="mt-3 flex flex-wrap items-end gap-2 rounded-md border border-border bg-muted/30 p-3">
                  <label className="flex flex-col gap-1 text-xs">
                    Etiqueta
                    <input
                      value={rotEtiqueta}
                      onChange={(e) => setRotEtiqueta(e.target.value)}
                      maxLength={60}
                      className="h-8 w-44 rounded border border-border bg-background px-2.5 text-xs outline-none focus:border-primary"
                    />
                  </label>
                  <label className="flex flex-col gap-1 text-xs">
                    Vigencia
                    <select
                      value={rotDias}
                      onChange={(e) => setRotDias(e.target.value)}
                      className="h-8 rounded border border-border bg-background px-2 text-xs outline-none focus:border-primary"
                    >
                      <option value="30">30 días</option>
                      <option value="90">90 días</option>
                      <option value="365">365 días</option>
                      <option value="">Sin caducidad</option>
                    </select>
                  </label>
                  <button type="submit" disabled={ocupado} className="h-8 rounded bg-primary px-3 text-xs font-semibold text-primary-foreground hover:bg-primary/90 disabled:opacity-50">
                    Emitir token
                  </button>
                  <button type="button" onClick={() => setRotandoId(null)} className="h-8 rounded border border-border px-2.5 text-xs hover:bg-muted">
                    Cancelar
                  </button>
                </form>
              )}

              {/* Tabla de tokens */}
              <div className="mt-3 overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="border-b border-border text-muted-foreground">
                      <th className="py-1.5 pr-3 font-medium">ID</th>
                      <th className="py-1.5 pr-3 font-medium">Etiqueta</th>
                      <th className="py-1.5 pr-3 font-medium">Estado</th>
                      <th className="py-1.5 pr-3 font-medium">Último uso</th>
                      <th className="py-1.5 pr-3 font-medium">Expira</th>
                      <th className="py-1.5 text-right font-medium">Acción</th>
                    </tr>
                  </thead>
                  <tbody>
                    {op.tokens.length === 0 ? (
                      <tr><td colSpan={6} className="py-2 text-muted-foreground">Sin tokens emitidos.</td></tr>
                    ) : op.tokens.map((t) => (
                      <tr key={t.id} className="border-b border-border/50 last:border-0">
                        <td className="py-1.5 pr-3 font-mono text-muted-foreground">#{t.id}</td>
                        <td className="py-1.5 pr-3 font-medium">{t.etiqueta}</td>
                        <td className="py-1.5 pr-3"><PillEstadoToken estado={t.estado} /></td>
                        <td className="py-1.5 pr-3 text-muted-foreground">{fmtFecha(t.ultimo_uso)}</td>
                        <td className="py-1.5 pr-3 text-muted-foreground">{t.expira_en ? fmtFecha(t.expira_en) : "Sin caducidad"}</td>
                        <td className="py-1.5 text-right">
                          {t.estado === "activo" ? (
                            <button
                              type="button"
                              disabled={ocupado}
                              onClick={() => void onRevocar(t.id)}
                              className="text-xs font-medium text-critico hover:underline disabled:opacity-50"
                            >
                              Revocar
                            </button>
                          ) : (
                            <span className="text-muted-foreground">—</span>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  )
}
