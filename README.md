# БСБД. Расчётно-графическая работа Харченко С. А.

Система управления жизненным циклом данных, два филиала, RBAC, FORCE RLS и Just-In-Time Access.
Скрипты предназначены для отдельного чистого кластера. Роли PostgreSQL глобальны в пределах кластера.

## Развёртывание PostgreSQL 17 в Docker Compose

Создайте `.env` по шаблону `.env.example` и задайте свой `DLM_POSTGRES_PASSWORD`.
Выполните команды из корня репозитория.

~~~sh
docker compose up -d --build --wait
docker compose exec -T db psql -X -U postgres -d dlm_rgz -f /lab/00_init.sql
docker compose exec -T db psql -X -U postgres -d dlm_rgz -f /lab/99_demo.sql
~~~

00_init.sql запускается один раз. Он включает pgAudit и pgcrypto и применяет все модули
с помощью \ir. Порт базы остаётся внутри сети Compose.
99_demo.sql проходит проверки ролей, валидации, аудита, RLS, JIT и оба эксперимента.
Сценарий JIT ждёт фактического истечения минуты, затем переподключается один раз.

## Отдельный экземпляр PostgreSQL 14+

Настройте PGHOST, PGPORT и PGUSER на отдельный кластер с администратором postgres.
Для варианта с pgAudit установите библиотеку своей версии PostgreSQL, добавьте pgaudit
в shared_preload_libraries и перезапустите этот экземпляр. Установите пакет pgcrypto.

~~~sh
createdb -U postgres dlm_rgz
psql -X -U postgres -d dlm_rgz -f sql/00_init.sql
psql -X -U postgres -d dlm_rgz -f sql/99_demo.sql
~~~

Учебный режим для сборки с pgcrypto и без pgAudit.

~~~sh
psql -X -U postgres -d dlm_rgz -v with_pgaudit=false -f sql/00_init.sql
~~~

Логины созданы без паролей. Автотесты запускаются администратором с SET SESSION AUTHORIZATION.
Для отдельных подключений через SCRAM задайте пароли нужным логинам интерактивно через
команду \password в psql. Сразу после входа клиент выполняет SELECT app.log_login(),
после чего активирует свою групповую роль. Это явная регистрация входа клиента.

## Демонстрация JIT

Используйте один Query Tool или одну сессию psql для запроса и удаления.
Запускать вручную можно через административную сессию с SET SESSION AUTHORIZATION usr_writer,
а затем SET ROLE app_writer. Закрытая временная таблица сохраняется до закрытия соединения.
Выдача и прикладной аудит сохраняются после COMMIT. При возврате соединения в пул
завершайте сеанс пользователя или гарантированно очищайте его состояние до следующего логина.
Для полной демонстрации безопаснее запустить 20_jit_tests.sql на учебных данных.

## Карта файлов

- sql/00_init.sql — роли, расширения и единая установка.
- sql/01_model.sql — модель, ключи, ограничения и базовые индексы.
- sql/02_rls.sql — функции контекста, политики, представления и прикладные права.
- sql/03_audit.sql — регистрация входов, триггеры, маскирование и архивирование.
- sql/04_functions.sql — операции регистрации и продления и журнал вызовов.
- sql/05_jit.sql — запрос временного права и проверяемое удаление.
- sql/06_seed.sql и 07_index.sql — данные и итоговый покрывающий индекс.
- sql/10_security_tests.sql и 20_jit_tests.sql — автоматизированные проверки.
- sql/30_check_benchmark.sql и 31_plan_query.sql, 32_rls_plans.sql — измерения.
- sql/99_demo.sql — общий запуск проверок.
- classification.csv — матрица «столбец → класс» для всех постоянных таблиц.
