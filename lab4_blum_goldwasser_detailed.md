# Подробный разбор лабораторной №4 --- Blum--Goldwasser

Формат: сначала каждая функция приводится целиком, затем под ней
объясняется каждая инструкция по порядку.

# 1. `blum_goldwasser.py`

## Импорты

``` python
"""Вероятностное шифрование Blum–Goldwasser (ЛР4, вариант 6)."""

import subprocess
from math import gcd
from secrets import randbelow
```

-   Строка документации описывает назначение модуля.
-   `subprocess` позволяет запускать внешние программы; здесь ---
    OpenSSL.
-   `gcd` вычисляет наибольший общий делитель и проверяет взаимную
    простоту чисел.
-   `randbelow` выбирает криптографически стойкое случайное целое число
    от `0` до `k-1`.

## 1.1. `generate_prime(bits)`

``` python
def generate_prime(bits):
    """Простое число заданной длины, сравнимое с 3 по модулю 4."""
    while True:
        result = subprocess.run(
            ["openssl", "prime", "-generate", "-bits", str(bits), "-hex"],
            check=True, capture_output=True, text=True,
        )
        prime = int(result.stdout.strip(), 16)
        if prime % 4 == 3:
            return prime
```

1.  `def generate_prime(bits):` объявляет функцию. `bits` --- длина
    числа в битах.
2.  Строка документации сообщает, что результат должен быть простым и
    удовлетворять (p`\bmod4`{=tex}=3).
3.  `while True:` запускает повторяющийся цикл. Он нужен, потому что не
    каждое сгенерированное простое число подходит по модулю четыре.
4.  `result = subprocess.run(...)` запускает OpenSSL и сохраняет
    результат выполнения:
    -   `"openssl"` --- запускаемая программа;
    -   `"prime"` --- команда для работы с простыми числами;
    -   `"-generate"` --- сгенерировать число;
    -   `"-bits"` --- далее указывается длина;
    -   `str(bits)` --- длина преобразуется в строку для командной
        строки;
    -   `"-hex"` --- вывести число в шестнадцатеричном виде.
5.  Параметры `check=True, capture_output=True, text=True` означают:
    сообщить об ошибке запуска, сохранить вывод программы и получить его
    как текст.
6.  `prime = int(result.stdout.strip(), 16)` берёт стандартный вывод
    OpenSSL, удаляет пробелы и переводы строк по краям, затем
    преобразует шестнадцатеричную запись в целое число.
7.  `if prime % 4 == 3:` проверяет, что остаток от деления числа на
    четыре равен трём.
8.  `return prime` возвращает подходящее число и завершает функцию. Если
    условие не выполнено, цикл повторяется.

## 1.2. `generate_key(bits=1024)`

``` python
def generate_key(bits=1024):
    """Закрытый ключ (p, q, a, b), где p ≡ q ≡ 3 (mod 4) и ap + bq = 1."""
    p = generate_prime(bits)
    q = generate_prime(bits)
    while q == p:
        q = generate_prime(bits)
    a = pow(p, -1, q)
    b = (1 - a * p) // q
    return p, q, a, b
```

1.  `def generate_key(bits=1024):` объявляет функцию генерации закрытого
    ключа. Если аргумент не передан, длина каждого простого числа равна
    1024 битам.
2.  Строка документации задаёт условия
    (p`\equiv `{=tex}q`\equiv3`{=tex}`\pmod4`{=tex}) и (ap+bq=1).
3.  `p = generate_prime(bits)` генерирует первое простое число.
4.  `q = generate_prime(bits)` генерирует второе простое число.
5.  `while q == p:` проверяет, не совпали ли числа. По условию алгоритма
    они должны быть различными.
6.  `q = generate_prime(bits)` внутри цикла повторно генерирует `q`,
    пока оно не станет отличным от `p`.
7.  `a = pow(p, -1, q)` находит обратный элемент `p` по модулю `q`, то
    есть такое `a`, что (ap`\equiv1`{=tex}`\pmod `{=tex}q). Например,
    для (p=499,q=547) получается (a=490).
8.  `b = (1 - a * p) // q` вычисляет второй коэффициент из равенства
    (ap+bq=1). Деление точное, потому что `a` выбран как обратный
    элемент.
9.  `return p, q, a, b` возвращает четыре компонента закрытого ключа.
    `n` здесь не вычисляется --- оно вычисляется в `public()` файла
    `main.py`.

## 1.3. `block_size(n)`

``` python
def block_size(n):
    """Длина блока h = floor(log2(floor(log2 n)))."""
    return (n.bit_length() - 1).bit_length() - 1
```

1.  `def block_size(n):` объявляет функцию вычисления длины блока.
2.  Строка документации задаёт формулу: \[
    h=`\left`{=tex}`\lfloor`{=tex}`\log`{=tex}\_2`\left`{=tex}(`\left`{=tex}`\lfloor`{=tex}`\log`{=tex}\_2
    n`\right`{=tex}`\rfloor`{=tex}`\right`{=tex})`\right`{=tex}`\rfloor`{=tex}.
    \]
3.  `return (n.bit_length() - 1).bit_length() - 1` вычисляет эту формулу
    без логарифмов с плавающей точкой. `bit_length()` возвращает число
    бит в двоичной записи числа без ведущих нулей. Для (n=272953):
    `n.bit_length()` равно 19, затем получается 18, `18.bit_length()`
    равно 5, и после вычитания единицы результат равен 4. Значит, размер
    блока --- четыре бита.

## 1.4. `encrypt(bits, n, r=None)`

``` python
def encrypt(bits, n, r=None):
    """Шифрует битовую строку. Возвращает (биты шифротекста, состояние x_{t+1})."""
    if n < 21 or n % 4 != 1:
        raise ValueError("n должно быть произведением двух разных простых Блюма")
    if bits.strip("01"):
        raise ValueError("сообщение должно содержать только биты 0 и 1")
    h = block_size(n)
    bits += "0" * (-len(bits) % h)

    if r is None:
        r = randbelow(n - 1) + 1
        while gcd(r, n) != 1:
            r = randbelow(n - 1) + 1
    state = pow(r, 2, n)

    mask = (1 << h) - 1
    blocks = []
    for start in range(0, len(bits), h):
        state = pow(state, 2, n)
        block = int(bits[start:start + h], 2) ^ (state & mask)
        blocks.append(f"{block:0{h}b}")
    return "".join(blocks), pow(state, 2, n)
```

1.  `def encrypt(bits, n, r=None):` объявляет шифрование. `bits` ---
    строка сообщения из нулей и единиц, `n` --- открытый ключ, `r` ---
    необязательное начальное случайное число.
2.  Строка документации сообщает, что возвращаются шифротекст и конечное
    состояние (x\_{t+1}).
3.  `if n < 21 or n % 4 != 1:` проверяет, что `n` не меньше 21 и даёт
    остаток 1 при делении на 4. Минимальное произведение двух различных
    простых чисел Блюма --- (3`\cdot7`{=tex}=21). Кроме того,
    (p`\equiv `{=tex}q`\equiv3`{=tex}`\pmod4`{=tex}), значит
    (pq`\equiv1`{=tex}`\pmod4`{=tex}). Это необходимые проверки, но они
    не доказывают простоту множителей.
4.  `raise ValueError(...)` прекращает выполнение с ошибкой, если `n` не
    прошло проверку.
5.  `if bits.strip("01"):` проверяет наличие символов, отличных от `0` и
    `1`. `strip` удаляет нули и единицы по краям строки; если внутри
    есть другой символ, он останется, и условие будет истинным.
6.  `raise ValueError(...)` сообщает, что сообщение должно содержать
    только биты.
7.  `h = block_size(n)` вычисляет длину одного блока.
8.  `bits += "0" * (-len(bits) % h)` дополняет сообщение нулями до
    длины, кратной `h`. `len(bits)` --- текущая длина; `-len(bits) % h`
    --- количество недостающих битов; умножение строки `"0"` создаёт
    нужное число нулей.
9.  `if r is None:` проверяет, передал ли вызывающий код начальное
    число. Если передал --- автоматическая генерация пропускается.
10. `r = randbelow(n - 1) + 1` выбирает случайное `r` в диапазоне от 1
    до `n-1`.
11. `while gcd(r, n) != 1:` проверяет взаимную простоту `r` и `n`.
12. `r = randbelow(n - 1) + 1` внутри цикла выбирает новое число, если
    НОД не равен единице. Цикл продолжается до выполнения
    (`\gcd`{=tex}(r,n)=1).
13. `state = pow(r, 2, n)` вычисляет начальное состояние
    (x_0=r\^2`\bmod `{=tex}n). Например, при (r=399,n=272953) получается
    (x_0=159201).
14. `mask = (1 << h) - 1` создаёт маску из `h` единиц. `1 << h` равно
    (2\^h), поэтому `mask` равно (2\^h-1). При `h=4` маска --- `1111₂`.
15. `blocks = []` создаёт пустой список для зашифрованных блоков.
16. `for start in range(0, len(bits), h):` перебирает начала блоков с
    шагом `h`. При `h=4` позиции будут 0, 4, 8, 12 и т. д.
17. `state = pow(state, 2, n)` вычисляет очередное состояние
    (x_i=x\_{i-1}\^2`\bmod `{=tex}n).
18. `block = int(bits[start:start + h], 2) ^ (state & mask)` выполняет
    шифрование блока: срез берёт `h` бит сообщения, `int(..., 2)`
    превращает их в число, `state & mask` извлекает младшие `h` бит
    состояния, `^` выполняет XOR. Формула: (c_i=m_i`\oplus `{=tex}p_i).
19. `blocks.append(f"{block:0{h}b}")` переводит результат обратно в
    двоичную строку шириной `h` и добавляет в список. `b` означает
    двоичный формат, `0` --- заполнение нулями слева.
20. `return "".join(blocks), pow(state, 2, n)` склеивает все блоки в
    одну строку и возвращает дополнительное состояние
    (x\_{t+1}=x_t\^2`\bmod `{=tex}n).

## 1.5. `decrypt(blocks, last_state, p, q, a, b)`

``` python
def decrypt(blocks, last_state, p, q, a, b):
    """Расшифровывает биты шифротекста. Возвращает биты открытого текста с дополнением."""
    n = p * q
    h = block_size(n)
    if len(blocks) % h:
        raise ValueError("длина шифротекста не кратна длине блока")

    t = len(blocks) // h
    d1 = pow((p + 1) // 4, t + 1, p - 1)
    d2 = pow((q + 1) // 4, t + 1, q - 1)
    u = pow(last_state, d1, p)
    v = pow(last_state, d2, q)
    state = (v * a * p + u * b * q) % n

    mask = (1 << h) - 1
    plain = []
    for start in range(0, len(blocks), h):
        state = pow(state, 2, n)
        block = int(blocks[start:start + h], 2) ^ (state & mask)
        plain.append(f"{block:0{h}b}")
    return "".join(plain)
```

1.  `def decrypt(...)` объявляет расшифрование. `blocks` --- строка
    шифротекста, `last_state` --- (x\_{t+1}), остальные параметры ---
    закрытый ключ.
2.  Строка документации уточняет: результат включает биты дополнения;
    удалить их можно позже, когда известна длина исходного файла.
3.  `n = p * q` восстанавливает модуль из закрытых множителей.
4.  `h = block_size(n)` вычисляет тот же размер блока, который
    использовался при шифровании.
5.  `if len(blocks) % h:` проверяет, делится ли длина шифротекста на
    `h`. Ненулевой остаток в условии Python считается истинным.
6.  `raise ValueError(...)` сообщает об ошибочной длине шифротекста.
7.  `t = len(blocks) // h` вычисляет количество блоков целочисленным
    делением.
8.  `d1 = pow((p + 1) // 4, t + 1, p - 1)` вычисляет: \[
    d_1=`\left`{=tex}(`\frac{p+1}{4}`{=tex}`\right`{=tex})\^{t+1}`\bmod`{=tex}(p-1).
    \] Основание целое, так как (p`\equiv3`{=tex}`\pmod4`{=tex}).
    Показатель `t+1` учитывает все переходы от (x_0) до (x\_{t+1}).
    Результат нужен для восстановления остатка (x_0) по модулю `p`.
9.  `d2 = pow((q + 1) // 4, t + 1, q - 1)` аналогично вычисляет
    показатель для модуля `q`.
10. `u = pow(last_state, d1, p)` вычисляет
    (u=x\_{t+1}\^{d_1}`\bmod `{=tex}p). При корректных параметрах это
    (x_0`\bmod `{=tex}p).
11. `v = pow(last_state, d2, q)` вычисляет
    (v=x\_{t+1}\^{d_2}`\bmod `{=tex}q), то есть (x_0`\bmod `{=tex}q).
12. `state = (v * a * p + u * b * q) % n` восстанавливает начальное
    состояние по китайской теореме об остатках: \[
    x_0=(vap+ubq)`\bmod `{=tex}n. \] Из (ap+bq=1) следует, что
    (ap`\equiv1`{=tex}`\pmod `{=tex}q), а
    (bq`\equiv1`{=tex}`\pmod `{=tex}p). Поэтому выражение имеет остаток
    `u` по модулю `p` и `v` по модулю `q`.
13. `mask = (1 << h) - 1` создаёт маску для выделения младших `h` бит.
14. `plain = []` создаёт список расшифрованных блоков.
15. `for start in range(0, len(blocks), h):` перебирает шифротекст
    блоками по `h` бит.
16. `state = pow(state, 2, n)` вычисляет очередное состояние генератора
    (x_i=x\_{i-1}\^2`\bmod `{=tex}n). Начальное состояние уже
    восстановлено, поэтому последовательность совпадает с использованной
    при шифровании.
17. `block = int(blocks[start:start + h], 2) ^ (state & mask)` берёт
    очередной блок шифротекста, преобразует его в число, извлекает
    младшие `h` бит состояния и выполняет XOR. Свойство
    ((m_i`\oplus `{=tex}p_i)`\oplus `{=tex}p_i=m_i) возвращает исходный
    блок.
18. `plain.append(f"{block:0{h}b}")` переводит восстановленное число в
    двоичную строку фиксированной длины и добавляет её в список.
19. `return "".join(plain)` склеивает восстановленные блоки в одну
    строку. Дополнение пока остаётся.

# 2. `main.py`

Этот файл связывает математический алгоритм с файлами и командами
терминала.

## Импорты

``` python
import argparse
import json
import subprocess
from pathlib import Path

import blum_goldwasser as bg
```

-   `argparse` разбирает команды и аргументы командной строки.
-   `json` читает и записывает JSON.
-   `subprocess` здесь нужен для ссылки на исключение
    `CalledProcessError`.
-   `Path` предоставляет удобную работу с путями и файлами.
-   `blum_goldwasser as bg` подключает криптографический модуль под
    коротким именем `bg`.

## 2.1. `read_json(path)`

``` python
def read_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))
```

1.  `def read_json(path):` объявляет функцию чтения JSON; `path` ---
    путь к файлу.
2.  `Path(path)` создаёт объект пути.
3.  `.read_text(encoding="utf-8")` читает файл как текст в UTF-8.
4.  `json.loads(...)` преобразует JSON-текст в объект Python, обычно в
    словарь.
5.  `return` возвращает полученный объект.

## 2.2. `write_json(path, data)`

``` python
def write_json(path, data):
    Path(path).write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
```

1.  `def write_json(path, data):` объявляет функцию записи JSON. `path`
    --- имя файла, `data` --- объект для записи.
2.  `json.dumps(data, indent=2)` превращает объект Python в JSON-текст с
    отступами в два пробела.
3.  `+ "\n"` добавляет перевод строки в конец.
4.  `Path(path).write_text(..., encoding="utf-8")` записывает полученный
    текст в файл в кодировке UTF-8. Если файл существует, его содержимое
    перезаписывается.

## 2.3. `keygen(args)`

``` python
def keygen(args):
    p, q, a, b = bg.generate_key(args.bits)
    write_json(args.output, {"p": hex(p), "q": hex(q), "a": hex(a), "b": hex(b)})
```

1.  `def keygen(args):` объявляет обработчик команды генерации закрытого
    ключа.
2.  `bg.generate_key(args.bits)` вызывает генератор ключа из
    `blum_goldwasser.py`; `args.bits` задаёт длину простых чисел.
3.  `p, q, a, b = ...` распределяет четыре возвращённых значения по
    переменным.
4.  `write_json(args.output, {...})` записывает ключ в указанный файл.
5.  `hex(p)`, `hex(q)`, `hex(a)`, `hex(b)` преобразуют числа в
    шестнадцатеричные строки. Сохраняются четыре поля закрытого ключа.

## 2.4. `public(args)`

``` python
def public(args):
    key = read_json(args.private_key)
    write_json(args.output, {"n": hex(int(key["p"], 16) * int(key["q"], 16))})
```

1.  `def public(args):` объявляет обработчик создания открытого ключа.
2.  `key = read_json(args.private_key)` читает JSON с закрытым ключом.
3.  `key["p"]` и `key["q"]` получают шестнадцатеричные строки с простыми
    числами.
4.  `int(..., 16)` преобразует каждую строку в целое число.
5.  `*` перемножает числа: (n=pq).
6.  `hex(...)` переводит произведение в шестнадцатеричную запись.
7.  `write_json(args.output, {"n": ...})` записывает открытый ключ,
    состоящий только из `n`.

## 2.5. `encrypt(args)` в `main.py`

``` python
def encrypt(args):
    n = int(read_json(args.key)["n"], 16)
    data = Path(args.input).read_bytes()
    bits = "".join(f"{byte:08b}" for byte in data)
    blocks, last_state = bg.encrypt(bits, n)
    write_json(args.output, {
        "length": len(data),
        "blocks": blocks,
        "last_state": hex(last_state),
    })
```

1.  `def encrypt(args):` объявляет обработчик шифрования файла.
2.  `read_json(args.key)` читает JSON с открытым ключом.
3.  `["n"]` извлекает поле `n`.
4.  `int(..., 16)` преобразует шестнадцатеричную запись в целое число.
5.  `data = Path(args.input).read_bytes()` читает исходный файл в виде
    байтов. Это позволяет обрабатывать не только текстовые, но и
    бинарные файлы.
6.  `bits = "".join(f"{byte:08b}" for byte in data)` преобразует каждый
    байт в восемь бит и склеивает их в одну строку:
    -   `for byte in data` перебирает байты;
    -   `f"{byte:08b}"` записывает каждый байт восемью двоичными
        цифрами;
    -   `"".join(...)` объединяет полученные строки.
7.  `blocks, last_state = bg.encrypt(bits, n)` вызывает математическую
    функцию шифрования и получает шифротекст и конечное состояние
    (x\_{t+1}).
8.  `write_json(args.output, {...})` записывает три поля:
    -   `length` --- исходная длина файла в байтах;
    -   `blocks` --- зашифрованная битовая строка;
    -   `last_state` --- конечное состояние в шестнадцатеричной записи.

    Длина сохраняется, чтобы при расшифровании удалить дополнение.

## 2.6. `decrypt(args)` в `main.py`

``` python
def decrypt(args):
    key = {name: int(value, 16) for name, value in read_json(args.key).items()}
    cipher = read_json(args.input)
    length = cipher["length"]
    bits = bg.decrypt(cipher["blocks"], int(cipher["last_state"], 16), **key)
    if length < 0 or length * 8 > len(bits):
        raise ValueError("неверная длина исходного файла")
    if "1" in bits[length * 8:]:
        raise ValueError("неверное дополнение")
    Path(args.output).write_bytes(bytes(
        int(bits[start:start + 8], 2) for start in range(0, length * 8, 8)
    ))
```

1.  `def decrypt(args):` объявляет обработчик расшифрования файла.
2.  `read_json(args.key)` читает закрытый ключ.
3.  `.items()` возвращает пары «имя поля --- значение».
4.  `{name: int(value, 16) for ...}` создаёт новый словарь: имена полей
    остаются прежними, а значения превращаются из шестнадцатеричных
    строк в целые числа.
5.  `cipher = read_json(args.input)` читает JSON с шифротекстом.
6.  `length = cipher["length"]` извлекает первоначальную длину файла в
    байтах.
7.  `bg.decrypt(...)` вызывает математическую функцию расшифрования:
    -   `cipher["blocks"]` --- зашифрованные блоки;
    -   `int(cipher["last_state"], 16)` --- конечное состояние,
        преобразованное из hex;
    -   `**key` --- распаковка словаря в именованные аргументы `p`, `q`,
        `a`, `b`.
8.  `if length < 0 or length * 8 > len(bits):` проверяет, что длина не
    отрицательна и что восстановленных битов достаточно. Умножение на 8
    переводит байты в биты.
9.  `raise ValueError(...)` сообщает об ошибочной длине файла.
10. `if "1" in bits[length * 8:]:` проверяет остаток строки после
    исходных данных. Там должно быть только нулевое дополнение.
11. `raise ValueError("неверное дополнение")` сообщает об ошибке, если в
    дополнении обнаружена единица.
12. `range(0, length * 8, 8)` создаёт позиции начала каждого байта: 0,
    8, 16 и т. д.
13. `bits[start:start + 8]` берёт очередные восемь бит.
14. `int(..., 2)` преобразует двоичную строку в число от 0 до 255.
15. `bytes(...)` собирает числа в последовательность байтов.
16. `Path(args.output).write_bytes(...)` записывает восстановленные
    байты в выходной файл. Перебор ограничен исходной длиной, поэтому
    дополнение отбрасывается.

## 2.7. `main()`

``` python
def main():
    parser = argparse.ArgumentParser(description="ЛР4, вариант 6. Blum–Goldwasser.")
    commands = parser.add_subparsers(dest="command", required=True)

    command = commands.add_parser("keygen", help="сгенерировать закрытый ключ")
    command.add_argument("output", type=Path)
    command.add_argument("--bits", type=int, default=1024, help="длина каждого простого")

    command = commands.add_parser("public", help="получить открытый ключ")
    command.add_argument("private_key", type=Path)
    command.add_argument("output", type=Path)

    for name, text in (("encrypt", "зашифровать файл"), ("decrypt", "расшифровать файл")):
        command = commands.add_parser(name, help=text)
        command.add_argument("input", type=Path)
        command.add_argument("key", type=Path)
        command.add_argument("output", type=Path)

    args = parser.parse_args()
    try:
        if args.command == "keygen":
            keygen(args)
        elif args.command == "public":
            public(args)
        elif args.command == "encrypt":
            encrypt(args)
        else:
            decrypt(args)
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as error:
        parser.error(str(error))
```

1.  `def main():` объявляет главную управляющую функцию.
2.  `argparse.ArgumentParser(...)` создаёт объект для разбора командной
    строки. `description` --- описание программы.
3.  `parser.add_subparsers(dest="command", required=True)` создаёт набор
    подкоманд. Выбранная команда сохранится в `args.command`;
    `required=True` требует указать команду.
4.  `commands.add_parser("keygen", ...)` регистрирует подкоманду
    генерации закрытого ключа.
5.  `command.add_argument("output", type=Path)` добавляет обязательный
    путь к выходному файлу.
6.  `command.add_argument("--bits", type=int, default=1024, ...)`
    добавляет необязательный параметр длины простых чисел. По умолчанию
    --- 1024 бита.
7.  `commands.add_parser("public", ...)` регистрирует команду создания
    открытого ключа.
8.  `command.add_argument("private_key", type=Path)` добавляет путь к
    закрытому ключу.
9.  `command.add_argument("output", type=Path)` добавляет путь для
    открытого ключа.
10. Цикл `for name, text in (...)` перебирает две пары: `encrypt` с
    описанием «зашифровать файл» и `decrypt` с описанием «расшифровать
    файл».
11. `commands.add_parser(name, help=text)` регистрирует текущую команду.
12. `command.add_argument("input", type=Path)` добавляет путь к входному
    файлу.
13. `command.add_argument("key", type=Path)` добавляет путь к файлу
    ключа.
14. `command.add_argument("output", type=Path)` добавляет путь к
    выходному файлу.
15. `args = parser.parse_args()` разбирает аргументы командной строки и
    создаёт объект с полями выбранной команды и её параметров.
16. `try:` начинает блок выполнения выбранной операции с обработкой
    перечисленных ниже ошибок.
17. `if args.command == "keygen":` проверяет, выбрана ли генерация
    закрытого ключа.
18. `keygen(args)` вызывает обработчик генерации ключа.
19. `elif args.command == "public":` проверяет, выбрано ли создание
    открытого ключа.
20. `public(args)` вызывает соответствующий обработчик.
21. `elif args.command == "encrypt":` проверяет, выбрано ли шифрование.
22. `encrypt(args)` вызывает обработчик шифрования файла.
23. `else:` обрабатывает оставшуюся допустимую команду --- `decrypt`.
24. `decrypt(args)` вызывает обработчик расшифрования.
25. `except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as error:`
    перехватывает указанные ошибки:

-   `OSError` --- проблемы с файлами или операционной системой;
-   `ValueError` --- некорректные значения;
-   `KeyError` --- отсутствует нужное поле словаря;
-   `CalledProcessError` --- ошибка выполнения OpenSSL.

26. `parser.error(str(error))` превращает ошибку в текст, выводит
    сообщение и завершает программу с ошибочным статусом.

## Запуск главной функции

``` python
if __name__ == "__main__":
    main()
```

-   `if __name__ == "__main__":` проверяет, запущен ли `main.py`
    непосредственно, а не импортирован из другого модуля.
-   `main()` запускает обработку командной строки.

# 3. Краткая схема связи функций

  Функция                              Назначение
  ------------------------------------ -------------------------------------
  `generate_prime()`                   Генерирует подходящее простое число
  `generate_key()`                     Создаёт закрытый ключ
  `block_size()`                       Вычисляет длину блока
  `encrypt()` в `blum_goldwasser.py`   Шифрует битовую строку
  `decrypt()` в `blum_goldwasser.py`   Расшифровывает битовую строку
  `read_json()`                        Читает JSON
  `write_json()`                       Записывает JSON
  `keygen()`                           Создаёт файл закрытого ключа
  `public()`                           Создаёт файл открытого ключа
  `encrypt()` в `main.py`              Шифрует файл
  `decrypt()` в `main.py`              Расшифровывает файл
  `main()`                             Управляет командами программы

# 4. Главная логика лабораторной в формулах

**Генерация ключей:**

\[ p,q`\equiv3`{=tex}`\pmod4`{=tex} \]

\[ n=pq \]

\[ ap+bq=1 \]

**Шифрование:**

\[ x_0=r\^2`\bmod `{=tex}n \]

\[ x_i=x\_{i-1}\^2`\bmod `{=tex}n \]

\[ p_i=x_i`\bmod2`{=tex}\^h \]

\[ c_i=m_i`\oplus `{=tex}p_i \]

\[ x\_{t+1}=x_t\^2`\bmod `{=tex}n \]

**Расшифрование:**

\[
d_1=`\left`{=tex}(`\frac{p+1}{4}`{=tex}`\right`{=tex})\^{t+1}`\bmod`{=tex}(p-1)
\]

\[
d_2=`\left`{=tex}(`\frac{q+1}{4}`{=tex}`\right`{=tex})\^{t+1}`\bmod`{=tex}(q-1)
\]

\[ u=x\_{t+1}\^{d_1}`\bmod `{=tex}p \]

\[ v=x\_{t+1}\^{d_2}`\bmod `{=tex}q \]

\[ x_0=(vap+ubq)`\bmod `{=tex}n \]

\[ m_i=c_i`\oplus `{=tex}p_i \]
