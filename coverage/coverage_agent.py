from pathlib import Path
import json
import psycopg2

# =========================================
# CẤU HÌNH DATABASE OPENAEV
# =========================================

DB_HOST = "localhost"
DB_PORT = 5432
DB_NAME = "openaev"

# Thay bằng tài khoản PostgreSQL thật của OpenAEV
DB_USER = "openaev"
DB_PASSWORD = "123456"

# =========================================
# THƯ MỤC LƯU KẾT QUẢ
# =========================================

OUTPUT_DIR = Path(
    r"C:\Users\Nguyen Thanh Dat\Documents\AN TOAN THONG TIN\NL NGANH ATTT\AI-Security-Agent\AI-Security-Agent\CoverageReports"
)


# =========================================
# KẾT NỐI DATABASE OPENAEV
# =========================================

def connect_database():
    connection = psycopg2.connect(
        host=DB_HOST,
        port=DB_PORT,
        database=DB_NAME,
        user=DB_USER,
        password=DB_PASSWORD,
    )
    return connection


# =========================================
# LẤY PHIÊN CHẠY (EXERCISE) MỚI NHẤT
# =========================================

def get_latest_exercise(connection):
    """Truy vấn lấy exercise mới nhất được tạo trong OpenAEV."""
    query = """
        SELECT 
            exercise_id, 
            exercise_name,
            exercise_created_at
        FROM exercises
        ORDER BY exercise_created_at DESC
        LIMIT 1;
    """

    cursor = connection.cursor()
    cursor.execute(query)
    row = cursor.fetchone()
    cursor.close()

    if row:
        return {
            "exercise_id": row[0],
            "exercise_name": row[1],
            "created_at": row[2],
        }

    return None


# =========================================
# LẤY MITRE ATT&CK TECHNIQUES THEO EXERCISE ID
# =========================================

def get_executed_techniques(connection, exercise_id):
    query = """
        SELECT DISTINCT
            ap.attack_pattern_external_id AS technique_id,
            ap.attack_pattern_name AS technique_name

        FROM injects i

        JOIN exercises e
            ON i.inject_exercise = e.exercise_id

        JOIN injectors_contracts_attack_patterns icap
            ON i.inject_injector_contract = icap.injector_contract_id

        JOIN attack_patterns ap
            ON icap.attack_pattern_id = ap.attack_pattern_id

        WHERE e.exercise_id = %s

        ORDER BY
            ap.attack_pattern_external_id;
    """

    cursor = connection.cursor()
    cursor.execute(query, (exercise_id,))
    rows = cursor.fetchall()
    cursor.close()

    techniques = []
    for row in rows:
        technique = {"technique_id": row[0], "technique_name": row[1]}
        techniques.append(technique)

    return techniques


# =========================================
# LƯU EXECUTED TECHNIQUES RA FILE JSON
# =========================================

def save_to_json(exercise_info, techniques):
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    output_file = OUTPUT_DIR / "executed_techniques.json"

    output = {
        "exercise_id": exercise_info["exercise_id"],
        "exercise_name": exercise_info["exercise_name"],
        "total_executed_techniques": len(techniques),
        "executed_techniques": techniques,
    }

    with open(output_file, "w", encoding="utf-8") as file:
        json.dump(output, file, indent=4, ensure_ascii=False)

    return output_file


# =========================================
# HIỂN THỊ DANH SÁCH TECHNIQUE
# =========================================

def print_techniques(techniques):
    if len(techniques) == 0:
        print("[-] Khong tim thay MITRE ATT&CK technique nao trong phien nay.")
        return

    print(f"[+] Tim thay {len(techniques)} techniques:\n")
    for technique in techniques:
        print(f'  - {technique["technique_id"]} : {technique["technique_name"]}')


# =========================================
# CHƯƠNG TRÌNH CHÍNH
# =========================================

def main():
    print("======================================")
    print("           COVERAGE AGENT             ")
    print("======================================")

    connection = None

    try:
        # BƯỚC 1: KẾT NỐI DATABASE
        print("\n[1] Dang ket noi PostgreSQL cua OpenAEV...")
        connection = connect_database()
        print("[+] Ket noi database thanh cong.")

        # BƯỚC 2: TỰ ĐỘNG TÌM PHIÊN CHẠY MỚI NHẤT
        print("\n[2] Dang tim phien chay (Exercise) moi nhat...")
        latest_exercise = get_latest_exercise(connection)

        if not latest_exercise:
            print("[-] Khong tim thay phien chay (Exercise) nao trong database.")
            return

        print(f"[+] Da tim thay phien chay moi nhat:")
        print(f"    - ID: {latest_exercise['exercise_id']}")
        print(f"    - Ten: {latest_exercise['exercise_name']}")
        print(f"    - Thoi gian tao: {latest_exercise['created_at']}")

        # BƯỚC 3: LẤY TECHNIQUE TỪ EXERCISE MỚI NHẤT
        print(
            f"\n[3] Dang lay MITRE ATT&CK techniques cua exercise ID: {latest_exercise['exercise_id']}..."
        )
        techniques = get_executed_techniques(
            connection, latest_exercise["exercise_id"]
        )

        # BƯỚC 4: HIỂN THỊ
        print()
        print_techniques(techniques)

        # BƯỚC 5: LƯU JSON
        output_file = save_to_json(latest_exercise, techniques)
        print(f"\n[4] Da luu ket qua vao file:\n    {output_file}")
        print("\n[+] Coverage Agent hoan thanh.")

    except psycopg2.Error as error:
        print("\n[-] Loi PostgreSQL:")
        print(error)

    except Exception as error:
        print("\n[-] Co loi xay ra:")
        print(error)

    finally:
        if connection is not None:
            connection.close()
            print("\n[+] Da dong ket noi database.")


if __name__ == "__main__":
    main()