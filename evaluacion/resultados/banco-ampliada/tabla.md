# Tabla comparativa — perfil bancario
n = 126 alertas (90 soportadas)  ·  baseline en su umbral optimo (nivel >= 5)

| Metrica | Prototipo | Baseline (Wazuh @optimo) |
|---------|-----------|--------------------------|
| Precision | 0.867 | 0.806 |
| Recall | 1.000 | 0.962 |
| F1 | 0.929 | 0.877 |
| Tasa de FP | 0.250 | 0.375 |

Matriz prototipo: {'vp': 78, 'fp': 12, 'vn': 36, 'fn': 0}
Matriz baseline: {'vp': 75, 'fp': 18, 'vn': 30, 'fn': 3}

Contenciones automáticas (sin humano): 43 · indebidas (FP/PROPIA): 1 · tasa de escalado al humano: 0.325
