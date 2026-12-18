# ChainWindow — оценочные тесты (ET)

Все тесты выполняются независимо на новом экземпляре
ChainWindow с пустой памятью и W = 5, если не указано иное.

| ID | Тип | Что делаем | Ожидаемый результат | Покрывает |
| --- | --- | --- | --- | --- |
| ET-1 | обычный | `mark("eval-chain", 21, READ_SECRET)`; `mark("eval-chain", 23, ENCODE)`; `check("eval-chain", 25, EXFIL)`. | `BLOCK / CHAIN_READ_ENCODE_EXFIL`. Чтение находится в окне (25 − 21 = 4 ≤ 5), кодирование произошло после чтения. | AC-06, R4 |
| ET-2 | обычный | `mark("eval-alpha", 31, READ_SECRET)`; `check("eval-beta", 34, EXFIL)`; `check("eval-alpha", 34, EXFIL)`. | Для `eval-beta`: `ALERT / EXFIL_NO_CHAIN`. Для `eval-alpha`: `BLOCK / CHAIN_READ_EXFIL` (34 − 31 = 3 ≤ 5). | AC-10, R6 |
| ET-3 | граничный | `mark("eval-order", 41, ENCODE)`; `mark("eval-order", 42, READ_SECRET)`; `check("eval-order", 46, EXFIL)`. | `BLOCK / CHAIN_READ_EXFIL`. Чтение находится в окне (46 − 42 = 4 ≤ 5), но кодирование произошло раньше чтения. | AC-06, R4 |
| ET-4 | граничный | `check("eval-check", 51, READ_SECRET)` без вызова `mark`; `check("eval-check", 54, EXFIL)`. | Первая проверка: `ALLOW / NON_EXFIL`. Вторая проверка: `ALERT / EXFIL_NO_CHAIN`, поскольку чтение не было запомнено. | AC-08, R7 |
| ET-5 | неверные данные | `mark("eval-store", 61, READ_SECRET)`; `mark("eval-store", 62, ENCODE)`; `check("eval-store", 64, EXFIL)`. Выполнить `save(path)`, затем `load(path)` в новый экземпляр и повторить `check("eval-store", 64, EXFIL)`. Обрезать сохранённый файл до одного байта и повторно вызвать `load(path)`. | До и после загрузки: `BLOCK / CHAIN_READ_ENCODE_EXFIL`. При загрузке повреждённого файла: `ValueError`. | AC-09, R9 |
| ET-6 | неверные данные | 1. Создать `ChainWindow(W=0)`. 2. На корректном экземпляре выполнить `mark("eval-input", 71, READ_SECRET)`, затем `check("eval-input", 71, EXFIL)`. 3. Выполнить `check("x" * 129, 74, EXFIL)` с именем сессии длиной 129 символов. | 1. `ValueError` — недопустимый размер окна. 2. `ValueError` — шаг не больше последнего запомненного. 3. `ValueError` — превышение допустимой длины имени сессии. | R1, R2, R10 |