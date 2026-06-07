import os
import xml.etree.ElementTree as ET
import csv
import re
from pathlib import Path

# --- CONFIG ---
ROOT = Path(__file__).resolve().parent
INPUT_DIR = ROOT / "inputFiles"
XML_FILE = str(INPUT_DIR / "process.xml")
INPUT_CSV = os.environ.get("INPUT_CSV", str(INPUT_DIR / "paths.csv"))

# =========================================================
# HELPERS
# =========================================================

def clean(text):
    """
    Limpia CDATA y espacios.
    """

    if text is None:
        return ""

    return re.sub(
        r"<!\[CDATA\[(.*?)\]\]>",
        r"\1",
        text,
        flags=re.DOTALL
    ).strip()


def to_bool(value):
    """
    Convierte valores CSV a boolean.
    """

    return str(value or "").strip().lower() == "true"

# =========================================================
# LEER ESTRUCTURA CSV
# =========================================================
def input_file(csv_file):
    columns = []

    with open(
        csv_file,
        newline='',
        encoding='utf-8-sig'
    ) as file:

        sample = file.read(4096)
        file.seek(0)

        dialect = csv.Sniffer().sniff(sample)
        reader = csv.DictReader(file, dialect=dialect)

        reader.fieldnames = [
            field.strip().replace('\ufeff', '')
            for field in reader.fieldnames
        ]

        for row in reader:
            structurePath = str(row.get("StructurePath") or "").strip()
            outputPath = str(row.get("OutputPath") or "").strip()

            explode_compound = to_bool(
                row.get("ExplodeCompoundAttribute")
            )

            key_prefix = str(
                row.get("keyPrefix") or ""
            ).strip()

            columns.append({
                "structurePath": structurePath,
                "outputPath": outputPath,
                "explode_compound": explode_compound,
                "key_prefix": key_prefix
            })

    return columns                    

def load_structure(csv_file):

    columns = []

    containers = set()

    root_repeating_nodes = set()

    child_repeating_nodes = set()
    

    with open(
        csv_file,
        newline='',
        encoding='utf-8'
    ) as f:

        sample = f.read(4096)
        f.seek(0)

        dialect = csv.Sniffer().sniff(sample)

        reader = csv.DictReader(f, dialect=dialect)

        # limpiar headers
        reader.fieldnames = [
            field.strip().replace('\ufeff', '')
            for field in reader.fieldnames
        ]

        for row in reader:

            ruta = (
                str(row.get("Ruta") or "")
                .strip()
                .strip("/")
            )

            nodo = (
                str(row.get("Nodo") or "")
                .strip()
            )

            tipo = (
                str(row.get("Tipo") or "")
                .strip()
                .lower()
            )

            es_repetible = to_bool(
                row.get("EsRepetible")
            )

            es_raiz = to_bool(
                row.get("EsRaiz")
            )

            explode_compound = to_bool(
                row.get("ExplodeCompoundAttribute")
            )
            nombre_columna = (
                str(row.get("NombreColumna") or "")
                .strip()
            )
            default_value= (
                str(row.get("Default") or "")
                .strip()
            )

            # --------------------------------------------
            # ruta completa
            # --------------------------------------------

            full_path = f"{ruta}/{nodo}".strip("/")

            parts = full_path.split("/")

            path_tuple = tuple(parts)

            # --------------------------------------------
            # repetibles
            # --------------------------------------------

            if es_repetible:

                if es_raiz:
                    root_repeating_nodes.add(
                        path_tuple
                    )
                else:
                    child_repeating_nodes.add(
                        path_tuple
                    )

            # --------------------------------------------
            # contenedores
            # --------------------------------------------

            if tipo == "contenedor":

                containers.add(path_tuple)

            # --------------------------------------------
            # columnas exportables
            # --------------------------------------------

            elif tipo in (
                "texto",
                "número",
                "numero",
                "constante"
            ):

                columns.append({
                    "full_path": full_path,
                    "parts": parts,
                    "explode_compound": explode_compound,
                    "nombre_columna": nombre_columna,
                    "default":default_value,
                    "tipo": tipo
                })

    return (
        columns,
        containers,
        root_repeating_nodes,
        child_repeating_nodes
    )

# =========================================================
# NAVEGACIÓN XML
# =========================================================

def get_relative_path_parts(
    target_parts,
    current_path_parts
):
    """
    Convierte ruta absoluta a relativa.

    Ejemplo:

    target:
        a/b/c/id

    current:
        a/b/c

    resultado:
        ["id"]
    """

    if (
        target_parts[
            :len(current_path_parts)
        ] == current_path_parts
    ):

        return target_parts[
            len(current_path_parts):
        ]

    return None


def extract_relative_value(
    elem,
    relative_parts
):
    """
    Extrae valor relativo desde subtree actual.
    """

    if relative_parts is None:
        return ""

    # mismo nodo
    if len(relative_parts) == 0:
        return clean(elem.text)

    current = elem

    for part in relative_parts:

        current = current.find(part)

        if current is None:
            return ""

    return clean(current.text)

# =========================================================
# CONSTRUIR FILA COMPLETA
# =========================================================

def build_complete_row(
    context_stack,
    current_elem,
    columns
):
    """
    Construye una fila completa usando:

    - contexto padre
    - subtree actual
    """

    row = {}

    current_path = [
        e.tag
        for e in context_stack
    ]

    for column in columns:
        
        if(column.get("tipo") == "constante"):
            row[column["nombre_columna"]] = column.get("default", "")
            continue

        target_parts = column["parts"]

        value = ""

        # ------------------------------------------------
        # CASO 1:
        # columna pertenece al subtree actual
        # ------------------------------------------------

        relative_parts = get_relative_path_parts(
            target_parts,
            current_path
        )

        if relative_parts is not None:

            value = extract_relative_value(
                current_elem,
                relative_parts
            )

        # ------------------------------------------------
        # CASO 2:
        # buscar en padres
        # ------------------------------------------------

        else:

            for i in range(len(context_stack) - 1, -1, -1):

                partial_path = [
                    e.tag
                    for e in context_stack[:i + 1]
                ]

                relative_parent_parts = (
                    get_relative_path_parts(
                        target_parts,
                        partial_path
                    )
                )

                if (
                    relative_parent_parts
                    is not None
                ):

                    parent_elem = context_stack[i]

                    value = extract_relative_value(
                        parent_elem,
                        relative_parent_parts
                    )

                    if value:
                        break

        row[column["nombre_columna"]] = value

    return row

# =========================================================
# PROCESAR XML
# =========================================================

def process_xml(
    xml_file,
    columns,
    root_repeating_nodes,
    child_repeating_nodes
):

    rows = []

    context_stack = []

    for event, elem in ET.iterparse(
        xml_file,
        events=("start", "end")
    ):

        # =================================================
        # START
        # =================================================

        if event == "start":

            context_stack.append(elem)

        # =================================================
        # END
        # =================================================

        elif event == "end":

            current_path = tuple(
                e.tag
                for e in context_stack
            )

            # --------------------------------------------
            # nodos hijo repetibles
            # --------------------------------------------

            if (
                current_path
                in child_repeating_nodes
            ):

                row = build_complete_row(
                    context_stack,
                    elem,
                    columns
                )

                rows.append(row)

            # IMPORTANTE:
            # no limpiar memoria todavía
            # elem.clear()

            context_stack.pop()

    return rows

# =========================================================
# EXPANDIR ATRIBUTOS COMPUESTOS
# =========================================================

def expand_compound_attributes(
    rows,
    columns,
    key_prefix_column=""
):
    """
    Expande columnas metadata-driven.

    Ejemplo:

        value1~code1~value2~code2

    genera:

        Elemento_RecordNumber_c
        Vista_c
        RecordNumber = valor_de_key_prefix_column~Elemento_RecordNumber_c~Vista_c

    Donde key_prefix_column es el nombre de una columna existente
    en el CSV de salida, definida en NombreColumna del STRUCTURE_CSV.
    """

    compound_columns = [
        c for c in columns
        if c.get("explode_compound")
    ]

    if not compound_columns:
        return rows

    expanded_rows = []

    for row in rows:

        generated = False

        for compound_col in compound_columns:

            column_name = compound_col["nombre_columna"]

            value = row.get(column_name, "")

            if not value:
                continue

            parts = value.split("~")

            if len(parts) % 2 != 0:
                print(
                    f"WARNING: atributo compuesto inválido: {value}"
                )
                continue

            generated = True

            for i in range(0, len(parts), 2):

                elemento = parts[i]
                vista = parts[i + 1]

                key_prefix_value = row.get(
                    key_prefix_column,
                    ""
                )

                new_row = row.copy()

                new_row["Elemento_RecordNumber_c"] = elemento
                new_row["Vista_c"] = vista

                new_row["RecordNumber"] = (
                    f"{key_prefix_value}~{elemento}~{vista}"
                )

                expanded_rows.append(new_row)

        if not generated:

            row["Elemento_RecordNumber_c"] = ""
            row["Vista_c"] = ""

            key_prefix_value = row.get(
                key_prefix_column,
                ""
            )

            if key_prefix_value:
                row["RecordNumber"] = f"{key_prefix_value}~~"
            else:
                row["RecordNumber"] = ""

            expanded_rows.append(row)

    return expanded_rows
    
def sanitize_csv_value(value):
    if value is None:
        return ""

    value = str(value)

    # reemplazar espacios no separables
    value = value.replace("\xa0", " ")

    # quitar saltos internos
    value = value.replace("\r", " ").replace("\n", " ")

    return value.strip()
# =========================================================
# MAIN
# =========================================================

def main():

    print("Leyendo estructura CSV...")
    (
        inputColumns
    ) = input_file(
        INPUT_CSV
    )
    
    for inputColumn in inputColumns:
        STRUCTURE_CSV = inputColumn["structurePath"]
        OUTPUT_CSV = inputColumn["outputPath"]
        
        (
            columns,
            containers,
            root_repeating_nodes,
            child_repeating_nodes
        ) = load_structure(
            STRUCTURE_CSV
        )
    
        print("Procesando XML...")
    
        rows = process_xml(
            XML_FILE,
            columns,
            root_repeating_nodes,
            child_repeating_nodes
        )
    
        print(
            "Expandiendo atributos compuestos..."
        )
        
        if inputColumn["explode_compound"]:
            rows = expand_compound_attributes(
            rows,
            columns,
            inputColumn["key_prefix"]
        )
        
        
        rows = [
            {k: sanitize_csv_value(v) for k, v in row.items()}
            for row in rows
        ]
        print("Escribiendo CSV...")
    
        column_names = [
            c["nombre_columna"]
            for c in columns
            if not c.get("explode_compound")
        ]
    
        # columnas generadas por expansión
        if inputColumn["explode_compound"]:
            column_names.extend([
                "Elemento_RecordNumber_c",
                "Vista_c",
                "RecordNumber"
            ])
    
        with open(
            OUTPUT_CSV,
            "w",
            newline="",
            encoding="utf-8"
        ) as f:
    
            writer = csv.DictWriter(
                f,
                fieldnames=column_names,
                extrasaction="ignore"
            )
    
            writer.writeheader()
    
            writer.writerows(rows)
    
        print(
            f"CSV generado: {OUTPUT_CSV}"
        )
    
        print(
            f"Total filas: {len(rows)}"
        )

# =========================================================
# ENTRYPOINT
# =========================================================

if __name__ == "__main__":
    main()