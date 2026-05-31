import sqlite3
from pathlib import Path
import bcrypt
import subprocess

DATABASE = "users.db"
SAFE_DIRECTORY = Path("./files").resolve()


def initialize_database():
    conn = sqlite3.connect(DATABASE)
    cursor = conn.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL
        )
    """)

    conn.commit()
    conn.close()


def create_user(username, password):
    password_hash = bcrypt.hashpw(
        password.encode("utf-8"),
        bcrypt.gensalt()
    ).decode("utf-8")

    conn = sqlite3.connect(DATABASE)
    cursor = conn.cursor()

    cursor.execute(
        "INSERT INTO users (username, password_hash) VALUES (?, ?)",
        (username, password_hash)
    )

    conn.commit()
    conn.close()


def login(username, password):
    conn = sqlite3.connect(DATABASE)
    cursor = conn.cursor()

    cursor.execute(
        "SELECT password_hash FROM users WHERE username = ?",
        (username,)
    )

    result = cursor.fetchone()
    conn.close()

    if not result:
        return False

    stored_hash = result[0]

    return bcrypt.checkpw(
        password.encode("utf-8"),
        stored_hash.encode("utf-8")
    )


def read_file(filename):
    requested_file = (SAFE_DIRECTORY / filename).resolve()

    if not str(requested_file).startswith(str(SAFE_DIRECTORY)):
        raise PermissionError("Acesso negado.")

    if not requested_file.exists():
        raise FileNotFoundError("Arquivo não encontrado.")

    return requested_file.read_text(encoding="utf-8")


def list_files():
    return [
        file.name
        for file in SAFE_DIRECTORY.iterdir()
        if file.is_file()
    ]


def show_date():
    result = subprocess.run(
        ["date"],
        capture_output=True,
        text=True,
        check=True
    )
    return result.stdout


def main():
    initialize_database()

    SAFE_DIRECTORY.mkdir(exist_ok=True)

    print("=== Sistema Seguro ===")

    while True:
        option = input(
            "\n1 - Criar usuário\n"
            "2 - Login\n"
            "3 - Listar arquivos\n"
            "4 - Ler arquivo\n"
            "5 - Mostrar data do sistema\n"
            "0 - Sair\n"
            "Opção: "
        )

        try:
            if option == "1":
                username = input("Usuário: ")
                password = input("Senha: ")

                create_user(username, password)
                print("Usuário criado.")

            elif option == "2":
                username = input("Usuário: ")
                password = input("Senha: ")

                if login(username, password):
                    print("Login realizado com sucesso.")
                else:
                    print("Credenciais inválidas.")

            elif option == "3":
                for file in list_files():
                    print("-", file)

            elif option == "4":
                filename = input("Nome do arquivo: ")
                print(read_file(filename))

            elif option == "5":
                print(show_date())

            elif option == "0":
                break

            else:
                print("Opção inválida.")

        except Exception as error:
            print(f"Erro: {error}")


if __name__ == "__main__":
    main()