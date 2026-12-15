# Evaluación del RAG por simulación de ataques

Sobre 43 alertas sintéticas etiquetadas (perímetro MITRE). Recuperación medida contra el `id` de ficha esperado (verdad estructural).

**Condiciones:** embedder `bge-m3-q8.gguf` (embedder_por_defecto) · generador `llm-6:llama-3.2-1b-q4.gguf` (generador_servidor)

## Recuperación: consulta Fija vs Agéntica

| Métrica | Fija | Agéntica |
|---|---|---|
| Hit Rate@1 | 0.44 | 0.44 |
| Hit Rate@3 | 0.65 | 0.65 |
| Hit Rate@5 | 0.70 | 0.70 |
| Precision@1 | 0.44 | 0.44 |
| Precision@3 | 0.29 | 0.29 |
| Precision@5 | 0.19 | 0.19 |
| MRR | 0.56 | 0.56 |
