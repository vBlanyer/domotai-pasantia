// «Cadena de este origen» en el detalle de Aprobaciones (diseno-correlacion-ampliada.md, parte 1): las fases
// previas del mismo origen y la subida de prioridad. Solo informa: la acción y el filtro no cambian.
import type { Cadena } from "@/api"
import { cn } from "@/lib/utils"
import { etiquetaFase, textoDesenlace, horaCorta } from "@/cadena"

export function BloqueCadena({ cadena, prioridad }: { cadena: Cadena; prioridad?: number | null }) {
  const sube = cadena.prioridad_antes != null && prioridad != null && prioridad > cadena.prioridad_antes
    ? ` Prioridad subida de P${cadena.prioridad_antes} a P${prioridad}.` : ""
  return (
    <section aria-label="Cadena de este origen" className="border-b border-border px-4 py-3">
      <h4 className="mb-2 text-[11px] font-medium text-muted-foreground">Cadena de este origen · últimas 24 h</h4>
      <div className={cn("rounded-md border px-3 py-2 text-[13px]",
        cadena.fase_avanzada ? "border-critico/40 bg-critico/10" : "border-aviso/40 bg-aviso/10")}>
        {cadena.fase_avanzada
          ? <><b className="font-semibold text-critico">Fase avanzada: el atacante ya entró.</b>{sube}</>
          : <><b className="font-semibold">Forma parte de una cadena del mismo origen.</b>{sube}</>}
      </div>
      <ol className="mt-2.5 space-y-1.5 border-l-2 border-border pl-3.5 text-[13px]">
        {cadena.fases.map((f, i) => (
          <li key={f.id_decision ?? i} className="relative">
            <span aria-hidden className="absolute -left-[20px] top-1.5 size-2.5 rounded-full bg-ok" />
            {[horaCorta(f.hora), `${etiquetaFase(f.fase)}${f.activo ? ` contra ${f.activo}` : ""}`].filter(Boolean).join(" · ")}
            <span className="block text-xs text-muted-foreground">
              {[textoDesenlace(f.desenlace), f.id_decision].filter(Boolean).join(" · ")}
            </span>
          </li>
        ))}
        <li className="relative font-semibold">
          <span aria-hidden className="absolute -left-[20px] top-1.5 size-2.5 rounded-full bg-critico" />
          {etiquetaFase(cadena.fase_actual)}
          <span className="block text-xs font-normal text-muted-foreground">esta decisión</span>
        </li>
      </ol>
    </section>
  )
}
