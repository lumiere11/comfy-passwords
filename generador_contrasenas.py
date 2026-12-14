"""Generador criptográficamente seguro de contraseñas ergonómicas para Mac QWERTY.

Combina aleatoriedad criptográfica (`secrets`) con un modelo biomecánico del
teclado QWERTY ANSI de Mac para minimizar el estiramiento de dedos sin
comprometer significativamente la entropía de las contraseñas generadas.
"""

from __future__ import annotations

import bisect
from dataclasses import dataclass
from enum import Enum
import math
import secrets

LONGITUD_MINIMA = 8
LONGITUD_MAXIMA = 12
LONGITUD_POR_DEFECTO = 12
MAX_DEDO_CONSECUTIVO_POR_DEFECTO = 1
MAX_MANO_CONSECUTIVA_POR_DEFECTO = 4


class Mano(Enum):
    """Mano asignada en mecanografía estándar."""

    IZQUIERDA = "izquierda"
    DERECHA = "derecha"


class Dedo(Enum):
    """Dedo responsable de presionar cada tecla en posición base."""

    MENIQUE_IZQ = "meñique_izq"
    ANULAR_IZQ = "anular_izq"
    MEDIO_IZQ = "medio_izq"
    INDICE_IZQ = "índice_izq"
    INDICE_DER = "índice_der"
    MEDIO_DER = "medio_der"
    ANULAR_DER = "anular_der"
    MENIQUE_DER = "meñique_der"


@dataclass(frozen=True)
class TeclaInfo:
    """Metadatos físicos y biomecánicos de una tecla en Mac QWERTY ANSI.

    Las coordenadas `(x, y)` están expresadas en unidades de ancho de tecla (1u)
    respecto al borde izquierdo del teclado y la fila base (`y = 0.0`),
    reflejando el escalonamiento horizontal real de un teclado ANSI de Mac.
    """

    caracter: str
    fila: int  # 0: números, 1: superior, 2: fila base (home row), 3: inferior
    x: float
    y: float
    mano: Mano
    dedo: Dedo
    es_home_row: bool


@dataclass(frozen=True)
class AnalisisErgonomia:
    """Resumen cuantitativo de ergonomía y seguridad de una contraseña."""

    contrasena: str
    puntaje_total: float
    puntaje_promedio: float
    nivel_comodidad: str
    porcentaje_home_row: float
    transiciones_mismo_dedo: int
    usos_shift: int
    entropia_estimada_bits: float


# Posición de reposo (home row) de cada dedo en unidades de tecla (1u).
# Nota: el meñique derecho descansa en la tecla `;` / `ñ` en (11.25, 0.0).
POSICION_REPOSO_DEDO: dict[Dedo, tuple[float, float]] = {
    Dedo.MENIQUE_IZQ: (2.25, 0.0),  # A
    Dedo.ANULAR_IZQ: (3.25, 0.0),   # S
    Dedo.MEDIO_IZQ: (4.25, 0.0),    # D
    Dedo.INDICE_IZQ: (5.25, 0.0),   # F
    Dedo.INDICE_DER: (8.25, 0.0),   # J
    Dedo.MEDIO_DER: (9.25, 0.0),    # K
    Dedo.ANULAR_DER: (10.25, 0.0),  # L
    Dedo.MENIQUE_DER: (11.25, 0.0), # ; / Ñ
}

# Multiplicador de esfuerzo biomecánico por fuerza e independencia del dedo.
FACTOR_ESFUERZO_DEDO: dict[Dedo, float] = {
    Dedo.INDICE_IZQ: 1.00,
    Dedo.INDICE_DER: 1.00,
    Dedo.MEDIO_IZQ: 1.00,
    Dedo.MEDIO_DER: 1.00,
    Dedo.ANULAR_IZQ: 1.25,
    Dedo.ANULAR_DER: 1.25,
    Dedo.MENIQUE_IZQ: 1.55,
    Dedo.MENIQUE_DER: 1.55,
}

# Multiplicador por fila: desplazarse lateralmente en home row es más cómodo
# que bajar a la fila inferior o estirarse dos filas hasta la fila numérica.
FACTOR_FILA: dict[int, float] = {
    0: 1.35,  # Fila numérica (2 filas arriba)
    1: 1.00,  # Fila superior (QWERTY)
    2: 0.75,  # Fila base / home row (solo afecta G y H; A-F y J-L tienen dist 0)
    3: 1.15,  # Fila inferior (flexión incómoda por escalonamiento ANSI)
}

# Mapa completo de teclas alfanuméricas en teclado Mac QWERTY ANSI.
TECLADO_MAC_QWERTY: dict[str, TeclaInfo] = {
    # Fila numérica (y = +2.0, desplazada a la izquierda respecto a QWERTY)
    "1": TeclaInfo("1", 0, 1.50, 2.0, Mano.IZQUIERDA, Dedo.MENIQUE_IZQ, False),
    "2": TeclaInfo("2", 0, 2.50, 2.0, Mano.IZQUIERDA, Dedo.ANULAR_IZQ, False),
    "3": TeclaInfo("3", 0, 3.50, 2.0, Mano.IZQUIERDA, Dedo.MEDIO_IZQ, False),
    "4": TeclaInfo("4", 0, 4.50, 2.0, Mano.IZQUIERDA, Dedo.INDICE_IZQ, False),
    "5": TeclaInfo("5", 0, 5.50, 2.0, Mano.IZQUIERDA, Dedo.INDICE_IZQ, False),
    "6": TeclaInfo("6", 0, 6.50, 2.0, Mano.DERECHA, Dedo.INDICE_DER, False),
    "7": TeclaInfo("7", 0, 7.50, 2.0, Mano.DERECHA, Dedo.INDICE_DER, False),
    "8": TeclaInfo("8", 0, 8.50, 2.0, Mano.DERECHA, Dedo.MEDIO_DER, False),
    "9": TeclaInfo("9", 0, 9.50, 2.0, Mano.DERECHA, Dedo.ANULAR_DER, False),
    "0": TeclaInfo("0", 0, 10.50, 2.0, Mano.DERECHA, Dedo.MENIQUE_DER, False),
    # Fila superior (y = +1.0)
    "q": TeclaInfo("q", 1, 2.00, 1.0, Mano.IZQUIERDA, Dedo.MENIQUE_IZQ, False),
    "w": TeclaInfo("w", 1, 3.00, 1.0, Mano.IZQUIERDA, Dedo.ANULAR_IZQ, False),
    "e": TeclaInfo("e", 1, 4.00, 1.0, Mano.IZQUIERDA, Dedo.MEDIO_IZQ, False),
    "r": TeclaInfo("r", 1, 5.00, 1.0, Mano.IZQUIERDA, Dedo.INDICE_IZQ, False),
    "t": TeclaInfo("t", 1, 6.00, 1.0, Mano.IZQUIERDA, Dedo.INDICE_IZQ, False),
    "y": TeclaInfo("y", 1, 7.00, 1.0, Mano.DERECHA, Dedo.INDICE_DER, False),
    "u": TeclaInfo("u", 1, 8.00, 1.0, Mano.DERECHA, Dedo.INDICE_DER, False),
    "i": TeclaInfo("i", 1, 9.00, 1.0, Mano.DERECHA, Dedo.MEDIO_DER, False),
    "o": TeclaInfo("o", 1, 10.00, 1.0, Mano.DERECHA, Dedo.ANULAR_DER, False),
    "p": TeclaInfo("p", 1, 11.00, 1.0, Mano.DERECHA, Dedo.MENIQUE_DER, False),
    # Fila base / home row (y = 0.0)
    "a": TeclaInfo("a", 2, 2.25, 0.0, Mano.IZQUIERDA, Dedo.MENIQUE_IZQ, True),
    "s": TeclaInfo("s", 2, 3.25, 0.0, Mano.IZQUIERDA, Dedo.ANULAR_IZQ, True),
    "d": TeclaInfo("d", 2, 4.25, 0.0, Mano.IZQUIERDA, Dedo.MEDIO_IZQ, True),
    "f": TeclaInfo("f", 2, 5.25, 0.0, Mano.IZQUIERDA, Dedo.INDICE_IZQ, True),
    "g": TeclaInfo("g", 2, 6.25, 0.0, Mano.IZQUIERDA, Dedo.INDICE_IZQ, True),
    "h": TeclaInfo("h", 2, 7.25, 0.0, Mano.DERECHA, Dedo.INDICE_DER, True),
    "j": TeclaInfo("j", 2, 8.25, 0.0, Mano.DERECHA, Dedo.INDICE_DER, True),
    "k": TeclaInfo("k", 2, 9.25, 0.0, Mano.DERECHA, Dedo.MEDIO_DER, True),
    "l": TeclaInfo("l", 2, 10.25, 0.0, Mano.DERECHA, Dedo.ANULAR_DER, True),
    # Fila inferior (y = -1.0)
    "z": TeclaInfo("z", 3, 2.75, -1.0, Mano.IZQUIERDA, Dedo.MENIQUE_IZQ, False),
    "x": TeclaInfo("x", 3, 3.75, -1.0, Mano.IZQUIERDA, Dedo.ANULAR_IZQ, False),
    "c": TeclaInfo("c", 3, 4.75, -1.0, Mano.IZQUIERDA, Dedo.MEDIO_IZQ, False),
    "v": TeclaInfo("v", 3, 5.75, -1.0, Mano.IZQUIERDA, Dedo.INDICE_IZQ, False),
    "b": TeclaInfo("b", 3, 6.75, -1.0, Mano.IZQUIERDA, Dedo.INDICE_IZQ, False),
    "n": TeclaInfo("n", 3, 7.75, -1.0, Mano.DERECHA, Dedo.INDICE_DER, False),
    "m": TeclaInfo("m", 3, 8.75, -1.0, Mano.DERECHA, Dedo.INDICE_DER, False),
}

# Teclas extremas filtradas por defecto:
# - q, p, z: extremos laterales/verticales con meñique.
# - 1, 0: extremos de la fila numérica con meñique (además confusos con l/O).
# - 6: mayor estiramiento diagonal de toda la fila numérica en ANSI.
TECLAS_EXTREMAS: frozenset[str] = frozenset({"q", "p", "z", "1", "0", "6"})

# Grupos ergonómicos para ponderación equilibrada (buena ergonomía sin colapsar entropía).
_LETRAS_HOME_REPOSO = frozenset("asdfjkl")
_LETRAS_HOME_INTERNAS = frozenset("gh")
_LETRAS_ALCANCE_COMODO = frozenset("eruitwocvnm")
_LETRAS_ALCANCE_MODERADO = frozenset("xyb")
_DIGITOS_COMODOS = frozenset("34578")
_DIGITOS_MODERADOS = frozenset("29")


def _construir_pool_ponderado(filtrar_extremos: bool = True) -> list[tuple[str, int]]:
    """Construye la lista de `(caracter, peso_entero)` para muestreo criptográfico.

    Los pesos enteros evitan sesgos de redondeo en punto flotante al combinarse
    con `secrets.randbelow` y mantienen una entropía de Shannon alta (~5.5 bits/carácter).
    """
    pool: list[tuple[str, int]] = []

    for tecla in TECLADO_MAC_QWERTY:
        if filtrar_extremos and tecla in TECLAS_EXTREMAS:
            continue

        if tecla.isdigit():
            if tecla in _DIGITOS_COMODOS:
                peso = 16
            elif tecla in _DIGITOS_MODERADOS:
                peso = 7
            else:
                peso = 3
            pool.append((tecla, peso))
        else:
            if tecla in _LETRAS_HOME_REPOSO:
                peso_min, peso_may = 30, 18
            elif tecla in _LETRAS_HOME_INTERNAS:
                peso_min, peso_may = 24, 14
            elif tecla in _LETRAS_ALCANCE_COMODO:
                peso_min, peso_may = 16, 10
            elif tecla in _LETRAS_ALCANCE_MODERADO:
                peso_min, peso_may = 7, 5
            else:
                peso_min, peso_may = 3, 2

            pool.append((tecla, peso_min))
            pool.append((tecla.upper(), peso_may))

    return pool


def _elegir_ponderado_seguro(opciones: list[tuple[str, int]]) -> str:
    """Selecciona un carácter ponderado usando únicamente `secrets.randbelow` (CSPRNG)."""
    if not opciones:
        raise ValueError("No hay caracteres disponibles para seleccionar.")

    pesos_acumulados: list[int] = []
    total = 0
    for _, peso in opciones:
        total += peso
        pesos_acumulados.append(total)

    # randbelow(total) genera un entero uniforme en [0, total - 1] con os.urandom.
    valor = secrets.randbelow(total)
    indice = bisect.bisect_right(pesos_acumulados, valor)
    return opciones[indice][0]


def costo_tecla_individual(caracter: str) -> float:
    """Calcula el esfuerzo estático de presionar una tecla desde la posición base."""
    clave = caracter.lower()
    if clave not in TECLADO_MAC_QWERTY:
        raise ValueError(
            f"Carácter no soportado en el mapa alfanumérico Mac QWERTY: {caracter!r}"
        )

    info = TECLADO_MAC_QWERTY[clave]
    reposo_x, reposo_y = POSICION_REPOSO_DEDO[info.dedo]
    distancia = math.hypot(info.x - reposo_x, info.y - reposo_y)

    return distancia * FACTOR_FILA[info.fila] * FACTOR_ESFUERZO_DEDO[info.dedo]


def calcular_puntaje_estiramiento(contrasena: str) -> float:
    """Calcula el puntaje estimado de estiramiento en un teclado Mac QWERTY.

    Cuanto menor sea el puntaje, más cómoda y ergonómica es la contraseña.
    El modelo suma:
      1. Estiramiento base desde la posición de reposo del dedo (distancia euclidiana
         ponderada por fila y fuerza del dedo).
      2. Costo de pulsar Shift en mayúsculas (incluyendo colisión si la tecla anterior
         usó el mismo meñique requerido para el Shift de la mano contraria).
      3. Penalización por repetir exactamente la misma tecla física consecutiva.
      4. Penalización por bigramas del mismo dedo (Same-Finger Bigram) y fatiga si
         el mismo dedo se usa más de dos veces seguidas.
      5. Pequeña penalización por rachas largas (>= 4) con la misma mano.
    """
    if not contrasena:
        raise ValueError("La contraseña no puede estar vacía.")

    puntaje = 0.0
    anterior_char: str | None = None
    anterior_info: TeclaInfo | None = None
    racha_dedo = 0
    racha_mano = 0

    for caracter in contrasena:
        clave = caracter.lower()
        if clave not in TECLADO_MAC_QWERTY:
            raise ValueError(
                f"Carácter no soportado en el mapa alfanumérico Mac QWERTY: {caracter!r}"
            )

        info = TECLADO_MAC_QWERTY[clave]

        # 1. Estiramiento estático de la tecla actual.
        puntaje += costo_tecla_individual(caracter)

        # 2. Costo de Shift para mayúsculas (en mecanografía se usa Shift contrario).
        if caracter.isupper():
            dedo_shift = (
                Dedo.MENIQUE_DER if info.mano is Mano.IZQUIERDA else Dedo.MENIQUE_IZQ
            )
            if anterior_char is not None and anterior_char.isupper() and anterior_info is not None:
                # Si la mano no cambió, el usuario mantiene presionado el mismo Shift.
                puntaje += 0.20 if anterior_info.mano is info.mano else 0.45
            else:
                puntaje += 0.35

            # Penalizar si la tecla previa ya había usado el meñique del Shift requerido.
            if anterior_info is not None and anterior_info.dedo is dedo_shift:
                puntaje += 0.30

        # 3-5. Costos dinámicos de transición entre teclas consecutivas.
        if anterior_char is not None and anterior_info is not None:
            if clave == anterior_char.lower():
                # Repetición de la misma tecla física (ej. "aa" o "aA").
                puntaje += 1.20
                racha_dedo += 1
            elif info.dedo is anterior_info.dedo:
                # Bigrama del mismo dedo (salto físico del mismo dedo entre teclas).
                salto = math.hypot(info.x - anterior_info.x, info.y - anterior_info.y)
                puntaje += 0.90 + (0.65 * salto)
                racha_dedo += 1
            else:
                racha_dedo = 1

            # Fatiga adicional por usar el mismo dedo 3 o más veces seguidas.
            if racha_dedo >= 3:
                puntaje += 1.00 * (racha_dedo - 2)

            # Balance entre manos: penalizar rachas largas de una sola mano.
            if info.mano is anterior_info.mano:
                racha_mano += 1
                if racha_mano >= 4:
                    puntaje += 0.30
            else:
                racha_mano = 1
        else:
            racha_dedo = 1
            racha_mano = 1

        anterior_char = caracter
        anterior_info = info

    return round(puntaje, 2)


def _entropia_shannon(opciones: list[tuple[str, int]]) -> float:
    """Calcula la entropía de Shannon H = -sum(p * log2(p)) para pesos enteros."""
    total = sum(peso for _, peso in opciones)
    return -sum((peso / total) * math.log2(peso / total) for _, peso in opciones)


def calcular_entropia_estimada(
    longitud: int,
    *,
    filtrar_extremos: bool = True,
    max_dedo_consecutivo: int = MAX_DEDO_CONSECUTIVO_POR_DEFECTO,
    max_mano_consecutiva: int = MAX_MANO_CONSECUTIVA_POR_DEFECTO,
) -> float:
    """Estima la entropía condicional total (en bits) del generador configurado.

    Considera la distribución ponderada inicial y la reducción de entropía en cada
    paso derivada de evitar repetir tecla, dedo consecutivo y rachas de una mano.
    """
    pool = _construir_pool_ponderado(filtrar_extremos=filtrar_extremos)
    total = sum(peso for _, peso in pool)
    h_inicial = _entropia_shannon(pool)

    if longitud <= 1:
        return round(h_inicial * longitud, 1)

    # Entropía condicional esperada en los pasos posteriores al primero.
    h_condicional = 0.0
    for caracter, peso in pool:
        tecla = caracter.lower()
        dedo = TECLADO_MAC_QWERTY[tecla].dedo
        if max_dedo_consecutivo == 1:
            restantes = [
                (c, w)
                for c, w in pool
                if TECLADO_MAC_QWERTY[c.lower()].dedo is not dedo
            ]
        else:
            restantes = [(c, w) for c, w in pool if c.lower() != tecla]
        h_condicional += (peso / total) * _entropia_shannon(restantes)

    # Ajuste conservador por el límite de racha de la misma mano.
    pasos_con_limite_mano = max(0, longitud - max_mano_consecutiva)
    penalizacion_mano = pasos_con_limite_mano * (0.5 ** (max_mano_consecutiva - 1))

    entropia_total = h_inicial + (longitud - 1) * h_condicional - penalizacion_mano
    return round(max(0.0, entropia_total), 1)


def _clasificar_comodidad(puntaje_promedio: float) -> str:
    """Traduce el puntaje promedio por carácter a una etiqueta legible."""
    if puntaje_promedio <= 1.05:
        return "Excelente"
    if puntaje_promedio <= 1.50:
        return "Muy cómoda"
    if puntaje_promedio <= 2.20:
        return "Moderada"
    return "Incómoda"


def analizar_ergonomia(
    contrasena: str,
    *,
    filtrar_extremos: bool = True,
    max_dedo_consecutivo: int = MAX_DEDO_CONSECUTIVO_POR_DEFECTO,
    max_mano_consecutiva: int = MAX_MANO_CONSECUTIVA_POR_DEFECTO,
) -> AnalisisErgonomia:
    """Genera un informe detallado de ergonomía y entropía aproximada."""
    puntaje_total = calcular_puntaje_estiramiento(contrasena)
    longitud = len(contrasena)
    puntaje_promedio = round(puntaje_total / longitud, 2)

    en_home_row = sum(
        1 for c in contrasena if TECLADO_MAC_QWERTY[c.lower()].es_home_row
    )
    porcentaje_home = round((en_home_row / longitud) * 100, 1)

    transiciones_mismo_dedo = 0
    for actual, siguiente in zip(contrasena, contrasena[1:]):
        dedo_actual = TECLADO_MAC_QWERTY[actual.lower()].dedo
        dedo_siguiente = TECLADO_MAC_QWERTY[siguiente.lower()].dedo
        if dedo_actual is dedo_siguiente:
            transiciones_mismo_dedo += 1

    usos_shift = sum(1 for c in contrasena if c.isupper())
    entropia_estimada = calcular_entropia_estimada(
        longitud,
        filtrar_extremos=filtrar_extremos,
        max_dedo_consecutivo=max_dedo_consecutivo,
        max_mano_consecutiva=max_mano_consecutiva,
    )

    return AnalisisErgonomia(
        contrasena=contrasena,
        puntaje_total=puntaje_total,
        puntaje_promedio=puntaje_promedio,
        nivel_comodidad=_clasificar_comodidad(puntaje_promedio),
        porcentaje_home_row=porcentaje_home,
        transiciones_mismo_dedo=transiciones_mismo_dedo,
        usos_shift=usos_shift,
        entropia_estimada_bits=entropia_estimada,
    )


def _cumple_composicion(contrasena: str) -> bool:
    """Verifica presencia simultánea de mayúscula, minúscula y dígito."""
    tiene_mayus = any(c.isupper() for c in contrasena)
    tiene_minus = any(c.islower() for c in contrasena)
    tiene_digito = any(c.isdigit() for c in contrasena)
    return tiene_mayus and tiene_minus and tiene_digito


def generar_contrasena(
    longitud: int = LONGITUD_POR_DEFECTO,
    *,
    filtrar_extremos: bool = True,
    max_dedo_consecutivo: int = MAX_DEDO_CONSECUTIVO_POR_DEFECTO,
    max_mano_consecutiva: int = MAX_MANO_CONSECUTIVA_POR_DEFECTO,
) -> str:
    """Genera una contraseña alfanumérica criptográficamente segura y ergonómica.

    Usa muestreo por rechazo sin sesgo posicional para garantizar la composición
    requerida (mayúsculas, minúsculas y números) mientras respeta todas las
    restricciones de ergonomía en teclado Mac QWERTY.

    Args:
        longitud: Longitud deseada entre 8 y 12 caracteres (por defecto 12).
        filtrar_extremos: Si es True, excluye teclas extremas (`Q`, `P`, `Z`, `1`, `0`, `6`).
        max_dedo_consecutivo: Máximo de pulsaciones consecutivas permitidas con
            el mismo dedo (por defecto 1: cero saltos consecutivos del mismo dedo).
        max_mano_consecutiva: Máximo de pulsaciones consecutivas con la misma
            mano para fomentar alternancia natural (por defecto 4).

    Returns:
        Contraseña alfanumérica segura y ergonómica.

    Raises:
        ValueError: Si los parámetros están fuera de los rangos válidos.
    """
    if not isinstance(longitud, int) or isinstance(longitud, bool):
        raise ValueError("La longitud debe ser un número entero.")
    if not (LONGITUD_MINIMA <= longitud <= LONGITUD_MAXIMA):
        raise ValueError(
            f"La longitud debe estar entre {LONGITUD_MINIMA} y {LONGITUD_MAXIMA} caracteres."
        )
    if (
        not isinstance(max_dedo_consecutivo, int)
        or isinstance(max_dedo_consecutivo, bool)
        or max_dedo_consecutivo < 1
    ):
        raise ValueError("max_dedo_consecutivo debe ser un entero mayor o igual a 1.")
    if (
        not isinstance(max_mano_consecutiva, int)
        or isinstance(max_mano_consecutiva, bool)
        or max_mano_consecutiva < 1
    ):
        raise ValueError("max_mano_consecutiva debe ser un entero mayor o igual a 1.")

    pool_base = _construir_pool_ponderado(filtrar_extremos=filtrar_extremos)

    while True:
        caracteres: list[str] = []
        ultimo_dedo: Dedo | None = None
        ultima_mano: Mano | None = None
        racha_dedo = 0
        racha_mano = 0

        for _ in range(longitud):
            ultima_tecla = caracteres[-1].lower() if caracteres else None
            dedo_bloqueado = (
                ultimo_dedo if racha_dedo >= max_dedo_consecutivo else None
            )
            mano_bloqueada = (
                ultima_mano if racha_mano >= max_mano_consecutiva else None
            )

            # Evitar repetir tecla física (ej. "aa" o "aA"), exceso de mismo dedo
            # y rachas largas en una sola mano.
            candidatos = [
                (char, peso)
                for char, peso in pool_base
                if char.lower() != ultima_tecla
                and TECLADO_MAC_QWERTY[char.lower()].dedo is not dedo_bloqueado
                and TECLADO_MAC_QWERTY[char.lower()].mano is not mano_bloqueada
            ]

            elegido = _elegir_ponderado_seguro(candidatos)
            info_actual = TECLADO_MAC_QWERTY[elegido.lower()]

            if info_actual.dedo is ultimo_dedo:
                racha_dedo += 1
            else:
                ultimo_dedo = info_actual.dedo
                racha_dedo = 1

            if info_actual.mano is ultima_mano:
                racha_mano += 1
            else:
                ultima_mano = info_actual.mano
                racha_mano = 1

            caracteres.append(elegido)

        contrasena = "".join(caracteres)
        if _cumple_composicion(contrasena):
            return contrasena


def main() -> None:
    """Ejecuta 5 ejemplos de generación y muestra una referencia comparativa."""
    longitudes_ejemplo = [12, 12, 12, 10, 8]

    print("=== Generador de Contraseñas Ergonómicas (Mac QWERTY) ===\n")
    for indice, longitud in enumerate(longitudes_ejemplo, start=1):
        contrasena = generar_contrasena(longitud=longitud)
        analisis = analizar_ergonomia(contrasena)
        print(
            f"Ejemplo {indice} ({longitud:2d} chars): {analisis.contrasena:<12} | "
            f"Estiramiento: {analisis.puntaje_total:5.2f} "
            f"(prom {analisis.puntaje_promedio:4.2f} - {analisis.nivel_comodidad:<10}) | "
            f"Home row: {analisis.porcentaje_home_row:5.1f}% | "
            f"Mismo dedo: {analisis.transiciones_mismo_dedo} | "
            f"~{analisis.entropia_estimada_bits:4.1f} bits"
        )

    # Referencia para contrastar la escala del puntaje de estiramiento.
    referencia_incomoda = "Q1p0Z9q1P0z6"
    ref_analisis = analizar_ergonomia(referencia_incomoda, filtrar_extremos=False)
    print("\n--- Referencia de contraste (teclas extremas sin ergonomía) ---")
    print(
        f"Referencia (12 chars): {ref_analisis.contrasena:<12} | "
        f"Estiramiento: {ref_analisis.puntaje_total:5.2f} "
        f"(prom {ref_analisis.puntaje_promedio:4.2f} - {ref_analisis.nivel_comodidad:<10}) | "
        f"Home row: {ref_analisis.porcentaje_home_row:5.1f}%"
    )


if __name__ == "__main__":
    main()
