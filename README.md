# Security pattern: tenant data isolation inside a VM
make secrets && make up      # Docker Compose
make k8s-up                  # Kubernetes (Docker Desktop)
make screenshot              # сводный вывод для отчёта

## Развёртывание в kind + Calico

Нужны: Docker, kind, kubectl, Python 3 с pytest. Команды выполняются из корня репозитория.
Цели `make k8s-up`, `make k8s-down` и `make secrets` для этого стенда не используются.

```bash
# 1. Кластер (CNI по умолчанию отключён, узел NotReady до шага 2)
kind create cluster --config deploy/kind-config.yaml
kubectl config use-context kind-security-pattern

# 2. Calico v3.28.0 (нужен для NetworkPolicy)
kubectl apply -f https://raw.githubusercontent.com/projectcalico/calico/v3.28.0/manifests/calico.yaml
kubectl -n kube-system rollout status ds/calico-node --timeout=300s
kubectl -n kube-system rollout status deploy/calico-kube-controllers --timeout=300s

# 3. Образы сервисов
make build
for s in gateway authorization processing security audit; do
  kind load docker-image $s:dev --name security-pattern || break
done

# 4. Пространства имён и RBAC песочницы
kubectl apply -f deploy/k8s/base/namespaces.yaml
kubectl apply -f deploy/k8s/40-processing-rbac.yaml

# 5. JWT-ключи и секрет (ключи хранятся вне репозитория;
#    deploy/k8s/secrets.dev.yaml - только шаблон, его не применять)
mkdir -p ~/.secrets/security-pattern
[ -f ~/.secrets/security-pattern/jwt_private.pem ] || openssl genpkey -algorithm RSA \
  -pkeyopt rsa_keygen_bits:2048 -out ~/.secrets/security-pattern/jwt_private.pem
openssl rsa -pubout -in ~/.secrets/security-pattern/jwt_private.pem \
  -out ~/.secrets/security-pattern/jwt_public.pem
chmod 600 ~/.secrets/security-pattern/*.pem
DSN='postgresql://app:app@postgres.security-pattern:5432/security'
kubectl -n security-pattern create secret generic svc-secrets \
  --from-file=jwt_private_key=$HOME/.secrets/security-pattern/jwt_private.pem \
  --from-file=jwt_public_key=$HOME/.secrets/security-pattern/jwt_public.pem \
  --from-literal=pdp_dsn=$DSN --from-literal=db_dsn=$DSN \
  --from-literal=audit_dsn=$DSN --from-literal=kms_token=dev-root

# 6. Init-скрипты БД (без этого ConfigMap postgres зависнет в ContainerCreating)
kubectl -n security-pattern create configmap postgres-initdb \
  --from-file=deploy/compose/initdb/01_schema.sql \
  --from-file=deploy/compose/initdb/02_security.sql \
  --from-file=deploy/compose/initdb/03_audit.sql

# 7. Postgres и Vault
kubectl apply -f deploy/k8s/50-backends.yaml
kubectl -n security-pattern rollout status deploy/postgres --timeout=180s
kubectl -n security-pattern rollout status deploy/vault --timeout=180s

# 8. Сервисы, сетевые политики, квоты, политика PDP
kubectl apply -k deploy/k8s/base
for d in audit authorization security processing gateway; do
  kubectl -n security-pattern rollout status deploy/$d --timeout=180s || break
done
kubectl -n security-pattern get pods      # семь подов 1/1

# 9. Доступ к gateway
kubectl port-forward -n security-pattern svc/gateway 18080:8080 >/dev/null 2>&1 &
sleep 2; curl -s localhost:18080/health; echo
```

## Проверка стенда

```bash
python3 tests/tools/collect_evidence.py
```

Скрипт пишет три файла в `evidence/`:
- `netpol_*`: из песочницы tenant-a открыт только `security:8443`, остальное заблокировано;
- `pytest_e2e_k8s_*`: e2e-тесты изоляции (ожидаемо `9 passed`);
- `audit_*`: журнал аудита и связность цепочки хешей.

Пересчёт хешей журнала по содержимому:

```bash
kubectl -n security-pattern port-forward svc/audit 18081:8080 >/dev/null 2>&1 &
sleep 2; curl -s localhost:18081/v1/verify; echo      # {"ok":true,"checked":N}
pkill -f 'port-forward.*svc/audit'
```

Только e2e-тесты: `E2E_BASE=http://localhost:18080 E2E_TARGET=k8s python3 -m pytest tests/e2e -v`
(без переменных тесты идут в compose-стенд на `localhost:8080`).

## Известные проблемы

- **Поды висят в ContainerCreating / Terminating, в событиях `FailedCreatePodSandBox ... Unauthorized`.**
  На долго живущем кластере (особенно после сна ноутбука) CNI-плагин Calico теряет авторизацию.
  Лечение: `kubectl -n kube-system rollout restart ds/calico-node`.
- **После рестарта gateway проброс порта не работает.** Старый `port-forward` держит порт:
  `pkill -f 'port-forward.*svc/gateway'`, затем поднять заново.

## Ограничения стенда

- Vault работает в dev-режиме: ключ хранится в памяти, токен `dev-root` записан в манифесте.
- У postgres нет постоянного тома: данные и журнал аудита теряются при рестарте пода.
- Аудит не блокирует запрос: после двух неудачных попыток отправки событие теряется.
- Цепочка хешей аудита без ключа: выявляет правку, удаление и вставку записей,
  но не полную перезапись журнала с пересчётом всех хешей.

Удаление стенда: `kind delete cluster --name security-pattern`.

## Развёртывание в kind + Calico

Нужны: Docker, kind, kubectl, Python 3 с pytest. Команды выполняются из корня репозитория.
Цели `make k8s-up`, `make k8s-down` и `make secrets` для этого стенда не используются.

```bash
# 1. Кластер (CNI по умолчанию отключён, узел NotReady до шага 2)
kind create cluster --config deploy/kind-config.yaml
kubectl config use-context kind-security-pattern

# 2. Calico v3.28.0 (нужен для NetworkPolicy)
kubectl apply -f https://raw.githubusercontent.com/projectcalico/calico/v3.28.0/manifests/calico.yaml
kubectl -n kube-system rollout status ds/calico-node --timeout=300s
kubectl -n kube-system rollout status deploy/calico-kube-controllers --timeout=300s

# 3. Образы сервисов
make build
for s in gateway authorization processing security audit; do
  kind load docker-image $s:dev --name security-pattern || break
done

# 4. Пространства имён и RBAC песочницы
kubectl apply -f deploy/k8s/base/namespaces.yaml
kubectl apply -f deploy/k8s/40-processing-rbac.yaml

# 5. JWT-ключи и секрет (ключи хранятся вне репозитория;
#    deploy/k8s/secrets.dev.yaml - только шаблон, его не применять)
mkdir -p ~/.secrets/security-pattern
[ -f ~/.secrets/security-pattern/jwt_private.pem ] || openssl genpkey -algorithm RSA \
  -pkeyopt rsa_keygen_bits:2048 -out ~/.secrets/security-pattern/jwt_private.pem
openssl rsa -pubout -in ~/.secrets/security-pattern/jwt_private.pem \
  -out ~/.secrets/security-pattern/jwt_public.pem
chmod 600 ~/.secrets/security-pattern/*.pem
DSN='postgresql://app:app@postgres.security-pattern:5432/security'
kubectl -n security-pattern create secret generic svc-secrets \
  --from-file=jwt_private_key=$HOME/.secrets/security-pattern/jwt_private.pem \
  --from-file=jwt_public_key=$HOME/.secrets/security-pattern/jwt_public.pem \
  --from-literal=pdp_dsn=$DSN --from-literal=db_dsn=$DSN \
  --from-literal=audit_dsn=$DSN --from-literal=kms_token=dev-root

# 6. Init-скрипты БД (без этого ConfigMap postgres зависнет в ContainerCreating)
kubectl -n security-pattern create configmap postgres-initdb \
  --from-file=deploy/compose/initdb/01_schema.sql \
  --from-file=deploy/compose/initdb/02_security.sql \
  --from-file=deploy/compose/initdb/03_audit.sql

# 7. Postgres и Vault
kubectl apply -f deploy/k8s/50-backends.yaml
kubectl -n security-pattern rollout status deploy/postgres --timeout=180s
kubectl -n security-pattern rollout status deploy/vault --timeout=180s

# 8. Сервисы, сетевые политики, квоты, политика PDP
kubectl apply -k deploy/k8s/base
for d in audit authorization security processing gateway; do
  kubectl -n security-pattern rollout status deploy/$d --timeout=180s || break
done
kubectl -n security-pattern get pods      # семь подов 1/1

# 9. Доступ к gateway
kubectl port-forward -n security-pattern svc/gateway 18080:8080 >/dev/null 2>&1 &
sleep 2; curl -s localhost:18080/health; echo
```

## Проверка стенда

```bash
python3 tests/tools/collect_evidence.py
```

Скрипт пишет три файла в `evidence/`:
- `netpol_*`: из песочницы tenant-a открыт только `security:8443`, остальное заблокировано;
- `pytest_e2e_k8s_*`: e2e-тесты изоляции (ожидаемо `9 passed`);
- `audit_*`: журнал аудита и связность цепочки хешей.

Пересчёт хешей журнала по содержимому:

```bash
kubectl -n security-pattern port-forward svc/audit 18081:8080 >/dev/null 2>&1 &
sleep 2; curl -s localhost:18081/v1/verify; echo      # {"ok":true,"checked":N}
pkill -f 'port-forward.*svc/audit'
```

Только e2e-тесты: `E2E_BASE=http://localhost:18080 E2E_TARGET=k8s python3 -m pytest tests/e2e -v`
(без переменных тесты идут в compose-стенд на `localhost:8080`).

## Известные проблемы

- **Поды висят в ContainerCreating / Terminating, в событиях `FailedCreatePodSandBox ... Unauthorized`.**
  На долго живущем кластере (особенно после сна ноутбука) CNI-плагин Calico теряет авторизацию.
  Лечение: `kubectl -n kube-system rollout restart ds/calico-node`.
- **После рестарта gateway проброс порта не работает.** Старый `port-forward` держит порт:
  `pkill -f 'port-forward.*svc/gateway'`, затем поднять заново.

## Ограничения стенда

- Vault работает в dev-режиме: ключ хранится в памяти, токен `dev-root` записан в манифесте.
- У postgres нет постоянного тома: данные и журнал аудита теряются при рестарте пода.
- Аудит не блокирует запрос: после двух неудачных попыток отправки событие теряется.
- Цепочка хешей аудита без ключа: выявляет правку, удаление и вставку записей,
  но не полную перезапись журнала с пересчётом всех хешей.

Удаление стенда: `kind delete cluster --name security-pattern`.
