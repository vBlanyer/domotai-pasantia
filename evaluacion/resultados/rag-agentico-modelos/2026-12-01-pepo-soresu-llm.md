# Evaluación del RAG por simulación de ataques

Sobre 16 alertas sintéticas etiquetadas (perímetro MITRE). Recuperación medida contra el `id` de ficha esperado (verdad estructural).

**Condiciones:** embedder `bge-m3-q8.gguf` (embedder_por_defecto) · generador `llm-6:soresu-llm` (generador_servidor)

## Recuperación: consulta Fija vs Agéntica

| Métrica | Fija | Agéntica |
|---|---|---|
| Hit Rate@1 | 0.50 | 0.69 |
| Hit Rate@3 | 0.81 | 1.00 |
| Hit Rate@5 | 0.94 | 1.00 |
| Precision@1 | 0.50 | 0.69 |
| Precision@3 | 0.38 | 0.46 |
| Precision@5 | 0.26 | 0.30 |
| MRR | 0.68 | 0.83 |

## Síntesis del 1B (justificación con contexto recuperado)
- Tasa de anclaje: 1.00  ·  Tasa de término: 0.19
- Justificaciones que cayeron a la plantilla: 2 de 16 (texto del modelo sin anclar, fallo o plazo superado)
- Escritas por el modelo (y ancladas): 14 de 16  ·  Término en las del modelo: 0.07

## Tiempos (plazo del banco: 120 s; producción: 120 s)
- Llamadas al modelo: 48 · media 2.8 s · máx 12.2 s · por encima de 120 s: 0
