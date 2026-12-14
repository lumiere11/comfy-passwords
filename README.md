# comfy-passwords

Generador criptográficamente seguro de contraseñas alfanuméricas ergonómicas para teclado QWERTY ANSI de Mac, sin dependencias externas.

## Características

- **Seguridad criptográfica:** Utiliza `secrets.randbelow` (CSPRNG) con pesos enteros y muestreo por rechazo sin sesgo posicional.
- **Longitud configurable:** Entre 8 y 12 caracteres (12 por defecto).
- **Composición garantizada:** Incluye al menos una mayúscula, una minúscula y un dígito.
- **Modelo biomecánico Mac QWERTY:**
  - Prioriza la fila base (`home row`: `A`, `S`, `D`, `F`, `G`, `H`, `J`, `K`, `L`) y teclas cercanas.
  - Filtra teclas extremas (`Q`, `P`, `Z`, `1`, `0`, `6`) por defecto.
  - Evita repeticiones consecutivas de la misma tecla, saltos consecutivos con el mismo dedo (`max_dedo_consecutivo=1`) y rachas largas con una sola mano (`max_mano_consecutiva=4`).
- **Métrica de estiramiento:** Incluye `calcular_puntaje_estiramiento()` y `analizar_ergonomia()` para evaluar distancia, esfuerzo por dedo, uso de Shift y entropía estimada.

## Uso

```bash
python3 generador_contrasenas.py
```

### Como módulo

```python
from generador_contrasenas import analizar_ergonomia, generar_contrasena

contrasena = generar_contrasena(longitud=12)
analisis = analizar_ergonomia(contrasena)
print(analisis)
```
