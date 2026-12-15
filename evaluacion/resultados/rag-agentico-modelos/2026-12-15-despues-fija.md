# Evaluación del RAG por simulación de ataques

Sobre 43 alertas sintéticas etiquetadas (perímetro MITRE). Recuperación medida contra el `id` de ficha esperado (verdad estructural).

**Condiciones:** embedder `bge-m3-q8.gguf` (embedder_por_defecto) · generador `llm-8:llama-3.2-1b-q4.gguf` (generador_servidor)

## Recuperación: consulta Fija vs Agéntica

| Métrica | Fija | Agéntica |
|---|---|---|
| Hit Rate@1 | 0.93 | 0.93 |
| Hit Rate@3 | 1.00 | 1.00 |
| Hit Rate@5 | 1.00 | 1.00 |
| Precision@1 | 0.93 | 0.93 |
| Precision@3 | 0.61 | 0.61 |
| Precision@5 | 0.38 | 0.38 |
| MRR | 0.97 | 0.97 |
