#!/usr/bin/env python3
"""Read-only, bounded stack discovery for code-mastery's Orient step.

Usage: python3 detect_stack.py [PROJECT_DIR] [--json] [--depth N]
                              [--max-files N] [--no-toolchains] [--self-test]
--depth limits where manifests (units) are looked for; source files below it are
still counted. --max-files limits the whole scan.
Exit codes: 0 = no actionable findings; 1 = warnings, a truncated scan or a
toolchain that does not fit the project; 2 = usage error or unreadable project
directory. No project code is imported or executed.

JSON schema (stable keys; paths relative to root unless explicitly absolute):
root: absolute string; languages: [{name, files}]; units: [{path, manifests,
languages, managers: [{ecosystem, manager, lockfile}], frameworks:
[{name, version, file}]}]; versions: [{name, version, file}]; data and
infrastructure: [string]; architecture_hints: [string]; surfaces: [string];
commands: [{unit, slot, command, source, default}] (source may join several
files with ", "); warnings: [{rule, path, message}]; references: [{path,
reasons: [string]}]; references_if_touched: same shape, for languages that are a
marginal part of the project; uncovered_languages: [string]; limits: [string]
(caps that were hit and what was skipped); toolchains: [{language, tool, path,
version, required: [{version, file}], source, alternative, fallback, status}].
alternative is null or {path, version}; fallback is a command or null.
--no-toolchains gives an empty list. JSON holds every unit and command; the text
form shows at most 15 units and says how many were left out.

Inference is evidence, not a build-system evaluator. Dynamic manifests,
conditional dependencies and arbitrary command aliases cannot be evaluated.
Version checks handle common numeric constraints, not full solvers. Toolchain
execution requires a recognized installation path; arbitrary PATH wrappers and
version-manager shims are skipped. No project-local executable is trusted.
The git index parser handles v2-v4; ignore matching is a reimplementation of the
common .gitignore syntax, not git itself.
"""
from __future__ import annotations

import argparse
import ast
import collections
import configparser
import fnmatch
import functools
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import time
import unicodedata
import xml.etree.ElementTree as ET

try:
    import tomllib
except ImportError:  # Python 3.8-3.10: bounded, literal-only fallback below.
    tomllib = None

SKIP = set('''node_modules vendor target dist build out .git .hg .svn .venv venv
 env __pycache__ .tox .mypy_cache .pytest_cache .ruff_cache .next .nuxt
 .svelte-kit .turbo .cache Pods DerivedData .gradle .dart_tool .pub-cache
 _build deps coverage .terraform .idea .vscode bower_components site-packages'''.split())
# Hidden directories that hold project configuration; every other one is skipped.
HIDDEN_KEPT = {'.github', '.gitlab', '.circleci', '.config', '.devcontainer', '.storybook'}
VENDORED = {'third_party', 'third-party', '3rdparty', 'Carthage'}
STATIC_ROOTS = {'public', 'static', 'wwwroot', 'webroot'}
STATIC_LIBS = {'lib', 'libs', 'plugins', 'vendors'}
NON_PRODUCT = set('''test tests testdata testing __tests__ __fixtures__ __mocks__ fixtures
 fixture example examples sample samples e2e doc docs benchmark benchmarks mocks'''.split())

EXTENSIONS = {}
for _lang, _exts in {
    'Rust': 'rs', 'JavaScript': 'js jsx mjs cjs', 'TypeScript': 'ts tsx mts cts',
    'Go': 'go', 'PHP': 'php phtml', 'Java': 'java', 'Kotlin': 'kt kts',
    'Python': 'py pyi pyw', 'Ruby': 'rb rake', 'C#': 'cs', 'Swift': 'swift',
    'C': 'c h', 'C++': 'cpp cc cxx hpp hxx hh', 'Dart': 'dart',
    'Elixir': 'ex exs', 'Shell': 'sh bash zsh fish', 'SQL': 'sql',
    'Vue': 'vue', 'Svelte': 'svelte', 'Astro': 'astro',
    'Scala': 'scala sc', 'Lua': 'lua', 'Zig': 'zig', 'R': 'r R',
    'Perl': 'pl pm', 'Haskell': 'hs lhs', 'Julia': 'jl',
    'Objective-C': 'm mm', 'Erlang': 'erl hrl', 'F#': 'fs fsx',
    'Groovy': 'groovy', 'Clojure': 'clj cljs cljc', 'OCaml': 'ml mli',
    'PowerShell': 'ps1 psm1', 'Solidity': 'sol', 'Nim': 'nim', 'Crystal': 'cr',
    'Elm': 'elm', 'GDScript': 'gd',
}.items():
    for _ext in _exts.split():
        EXTENSIONS['.' + _ext] = _lang
LANG_REFS = {
    'Rust': 'rust', 'JavaScript': 'javascript-typescript',
    'TypeScript': 'javascript-typescript', 'Vue': 'javascript-typescript',
    'Svelte': 'javascript-typescript', 'Astro': 'javascript-typescript',
    'Go': 'go', 'PHP': 'php',
    'Java': 'java', 'Kotlin': 'kotlin', 'Python': 'python', 'Ruby': 'ruby',
    'C#': 'csharp', 'Swift': 'swift', 'C': 'c-cpp', 'C++': 'c-cpp',
    'Dart': 'dart-flutter', 'Elixir': 'elixir', 'Shell': 'shell',
}
MANIFESTS = {
    'package.json': ('node', 'JavaScript'), 'Cargo.toml': ('rust', 'Rust'),
    'go.mod': ('go', 'Go'), 'composer.json': ('php', 'PHP'),
    'pyproject.toml': ('python', 'Python'), 'Pipfile': ('python', 'Python'),
    'setup.py': ('python', 'Python'), 'setup.cfg': ('python', 'Python'),
    'Gemfile': ('ruby', 'Ruby'), 'pom.xml': ('java', 'Java'),
    'build.gradle': ('gradle', 'Java'), 'build.gradle.kts': ('gradle', 'Kotlin'),
    'settings.gradle': ('gradle', 'Java'), 'settings.gradle.kts': ('gradle', 'Kotlin'),
    'Directory.Packages.props': ('dotnet', 'C#'), 'Package.swift': ('swift', 'Swift'),
    'pubspec.yaml': ('dart', 'Dart'), 'mix.exs': ('elixir', 'Elixir'),
    'CMakeLists.txt': ('cmake', 'C++'), 'Makefile': ('make', 'C'),
    'meson.build': ('meson', 'C++'), 'conanfile': ('conan', 'C++'),
    'conanfile.py': ('conan', 'C++'), 'conanfile.txt': ('conan', 'C++'),
    'vcpkg.json': ('vcpkg', 'C++'),
}
GENERIC_BUILD = ('cmake', 'make', 'meson', 'conan', 'vcpkg')
LOCKS = {
    'node': [('pnpm-lock.yaml', 'pnpm'), ('yarn.lock', 'yarn'), ('bun.lock', 'bun'),
             ('bun.lockb', 'bun'), ('package-lock.json', 'npm'), ('npm-shrinkwrap.json', 'npm')],
    'rust': [('Cargo.lock', 'cargo')], 'go': [('go.sum', 'go')],
    'php': [('composer.lock', 'composer')],
    'python': [('uv.lock', 'uv'), ('poetry.lock', 'poetry'), ('pdm.lock', 'pdm'),
               ('Pipfile.lock', 'pipenv')],
    'ruby': [('Gemfile.lock', 'bundle')], 'gradle': [('gradle.lockfile', 'gradle')],
    'dotnet': [('packages.lock.json', 'dotnet')],
    'swift': [('Package.resolved', 'swift')], 'dart': [('pubspec.lock', 'dart')],
    'elixir': [('mix.lock', 'mix')],
}
LOCK_NAMES = {name for locks in LOCKS.values() for name, _ in locks}
MANAGERS = dict(node='npm', rust='cargo', go='go', php='composer', python='pip',
                ruby='bundle', java='maven', gradle='gradle', dotnet='dotnet',
                swift='swift', dart='dart', elixir='mix', cmake='cmake',
                make='make', meson='meson', conan='conan', vcpkg='vcpkg')

PG, MY, LITE, MONGO, REDIS = 'PostgreSQL', 'MySQL / MariaDB', 'SQLite', 'MongoDB', 'Redis'
SEARCH, KAFKA, RABBIT = 'Elasticsearch / OpenSearch', 'Kafka', 'RabbitMQ'
S3, MSSQL = 'S3-compatible storage', 'SQL Server'
_LABELS = dict(pg=PG, mysql=MY, sqlite=LITE, mongo=MONGO, redis=REDIS, search=SEARCH,
               kafka=KAFKA, rabbit=RABBIT, s3=S3, mssql=MSSQL)
# One row per package family: "names | surfaces | data store". Names are exact
# (or globs), so "vector" is never Ecto and "quartz" is never Quart. A leading
# "-" keeps a package as evidence but out of the printed framework list.
CATALOG = {
    'node': '''
express fastify hono koa @nestjs/core @adonisjs/core elysia @trpc/server @hapi/hapi restify | http-api
next nuxt @sveltejs/kit @remix-run/node @remix-run/express @remix-run/serve @react-router/node @react-router/serve @tanstack/react-start | http-api browser-ui
react-native expo @capacitor/core @ionic/* | mobile-ui
electron @tauri-apps/api | browser-ui
react react-router react-router-dom @remix-run/* astro vue svelte @angular/core solid-js preact lit | browser-ui
prisma @prisma/client drizzle-orm kysely typeorm sequelize mikro-orm @mikro-orm/* knex objection | database
mongoose mongodb | database | mongo
pg postgres @neondatabase/serverless | database | pg
mysql mysql2 mariadb | database | mysql
better-sqlite3 sqlite3 @libsql/client | database | sqlite
mssql tedious | database | mssql
redis ioredis @upstash/redis | cache | redis
bullmq bull | background-jobs | redis
agenda bree node-cron pg-boss inngest @temporalio/* | background-jobs
amqplib amqp-connection-manager | background-jobs | rabbit
kafkajs node-rdkafka @confluentinc/kafka-javascript | background-jobs | kafka
@elastic/elasticsearch @opensearch-project/opensearch | database | search
@aws-sdk/client-s3 minio | | s3
@supabase/supabase-js | database auth | pg
firebase firebase-admin | auth
zod valibot ajv joi yup class-validator helmet |
jsonwebtoken jose passport passport-* next-auth @auth/* better-auth lucia express-session @fastify/session @fastify/jwt @nestjs/jwt @nestjs/passport @clerk/* iron-session openid-client | auth
-bcrypt -bcryptjs -argon2 -@node-rs/argon2 -cookie-session -express-jwt | auth
multer @fastify/multipart busboy formidable multiparty express-fileupload uploadthing | file-upload
axios undici got node-fetch ky superagent request | outbound-http
graphql @apollo/server @apollo/client apollo-server* graphql-yoga mercurius @nestjs/graphql | graphql
@grpc/grpc-js @connectrpc/* | grpc
socket.io socket.io-client ws colyseus @colyseus/* @fastify/websocket @nestjs/websockets | websocket
stripe @stripe/* omise | money-or-stock
openai @anthropic-ai/* ai @ai-sdk/* langchain @langchain/* llamaindex ollama @google/genai @google/generative-ai @mistralai/mistralai @modelcontextprotocol/* | llm
vite vitest jest mocha playwright @playwright/test cypress |
''',
    'rust': '''
axum actix-web rocket poem salvo loco-rs warp | http-api
tonic | grpc
async-graphql juniper | graphql
tokio-tungstenite tungstenite | websocket
leptos dioxus yew tauri | browser-ui
sqlx diesel sea-orm | database
tokio-postgres | database | pg
rusqlite | database | sqlite
redis fred deadpool-redis | cache | redis
mongodb | database | mongo
rdkafka | background-jobs | kafka
lapin | background-jobs | rabbit
elasticsearch | database | search
aws-sdk-s3 | | s3
reqwest ureq | outbound-http
jsonwebtoken oauth2 openidconnect axum-login tower-sessions argon2 | auth
apalis | background-jobs
async-stripe | money-or-stock
async-openai rmcp ollama-rs rig-core | llm
tokio serde |
''',
    'go': '''
github.com/gin-gonic/gin github.com/labstack/echo* github.com/gofiber/fiber* github.com/go-chi/chi* github.com/gorilla/mux github.com/danielgtaylor/huma* | http-api
connectrpc.com/connect google.golang.org/grpc | grpc
github.com/99designs/gqlgen github.com/graphql-go/* | graphql
github.com/gorilla/websocket github.com/coder/websocket nhooyr.io/websocket | websocket
gorm.io/gorm entgo.io/ent github.com/jmoiron/sqlx github.com/uptrace/bun | database
gorm.io/driver/postgres github.com/jackc/pgx* github.com/lib/pq | database | pg
gorm.io/driver/mysql github.com/go-sql-driver/mysql | database | mysql
gorm.io/driver/sqlite github.com/mattn/go-sqlite3 modernc.org/sqlite | database | sqlite
go.mongodb.org/mongo-driver* | database | mongo
github.com/redis/go-redis* github.com/go-redis/redis* | cache | redis
github.com/segmentio/kafka-go github.com/twmb/franz-go github.com/IBM/sarama github.com/confluentinc/confluent-kafka-go* | background-jobs | kafka
github.com/rabbitmq/amqp091-go github.com/streadway/amqp | background-jobs | rabbit
github.com/elastic/go-elasticsearch* github.com/opensearch-project/opensearch-go* | database | search
github.com/aws/aws-sdk-go-v2/service/s3 github.com/minio/minio-go* | | s3
github.com/golang-jwt/jwt* golang.org/x/oauth2 github.com/coreos/go-oidc* github.com/lestrrat-go/jwx* github.com/alexedwards/scs* | auth
github.com/go-resty/resty* | outbound-http
github.com/hibiken/asynq github.com/riverqueue/river go.temporal.io/sdk | background-jobs
github.com/stripe/stripe-go* | money-or-stock
github.com/sashabaranov/go-openai github.com/openai/openai-go* github.com/anthropics/anthropic-sdk-go github.com/modelcontextprotocol/go-sdk github.com/mark3labs/mcp-go github.com/tmc/langchaingo github.com/ollama/ollama | llm
''',
    'php': '''
laravel/framework laravel/lumen-framework symfony/framework-bundle slim/slim laminas/laminas-mvc codeigniter4/framework cakephp/cakephp yiisoft/* api-platform/* | http-api
livewire/* inertiajs/* | browser-ui
doctrine/orm doctrine/dbal | database
guzzlehttp/guzzle symfony/http-client | outbound-http
symfony/security-bundle laravel/passport laravel/sanctum laravel/fortify laravel/breeze laravel/jetstream laravel/socialite tymon/jwt-auth firebase/php-jwt lcobucci/jwt | auth
symfony/messenger | background-jobs
laravel/horizon | background-jobs | redis
predis/predis -ext-redis | cache | redis
mongodb/* jenssegers/mongodb | database | mongo
php-amqplib/php-amqplib | background-jobs | rabbit
league/flysystem-aws-s3-v3 | | s3
-ext-pdo_mysql -ext-mysqli | database | mysql
-ext-pdo_pgsql -ext-pgsql | database | pg
elasticsearch/elasticsearch opensearch-project/opensearch-php | database | search
webonyx/graphql-php nuwave/lighthouse | graphql
stripe/stripe-php omise/omise-php | money-or-stock
openai-php/* prism-php/* | llm
laminas/* symfony/* phpunit/phpunit pestphp/pest phpstan/phpstan larastan/larastan |
''',
    'python': '''
django djangorestframework django-ninja | http-api database
fastapi litestar flask quart starlette tornado sanic falcon bottle pyramid | http-api
aiohttp | http-api outbound-http
sqlalchemy sqlmodel alembic peewee tortoise-orm | database
psycopg psycopg2 psycopg2-binary asyncpg | database | pg
pymysql mysqlclient aiomysql mysql-connector-python | database | mysql
aiosqlite | database | sqlite
pymongo motor beanie mongoengine | database | mongo
redis | cache | redis
elasticsearch opensearch-py | database | search
kafka-python confluent-kafka aiokafka | background-jobs | kafka
pika aio-pika | background-jobs | rabbit
minio | | s3
celery dramatiq rq arq huey | background-jobs
requests httpx urllib3 | outbound-http
pyjwt authlib python-jose passlib argon2-cffi django-allauth flask-login | auth
python-multipart | file-upload
strawberry-graphql* graphene* ariadne | graphql
grpcio* | grpc
websockets channels python-socketio flask-socketio | websocket
openai anthropic langchain* llama-index* ollama mcp fastmcp litellm pydantic-ai* google-genai google-generativeai | llm
stripe | money-or-stock
streamlit gradio | browser-ui
odoo | http-api database browser-ui | pg
pydantic numpy pandas polars torch pytest |
''',
    'ruby': '''
rails | http-api database
hanami sinatra roda grape | http-api
sidekiq resque | background-jobs | redis
good_job | background-jobs | pg
solid_queue delayed_job | background-jobs
devise rodauth rodauth-rails omniauth* doorkeeper jwt pundit cancancan -bcrypt | auth
sequel activerecord | database
pg | database | pg
mysql2 trilogy | database | mysql
sqlite3 | database | sqlite
mongoid mongo | database | mongo
redis | cache | redis
elasticsearch* opensearch* searchkick | database | search
aws-sdk-s3 | | s3
faraday httparty rest-client http typhoeus | outbound-http
graphql | graphql
grpc | grpc
shrine carrierwave | file-upload
stripe money-rails | money-or-stock
ruby-openai anthropic ruby_llm langchainrb | llm
turbo-rails stimulus-rails view_component | browser-ui
rspec-rails rspec minitest rubocop brakeman |
''',
    'java': '''
*:spring-boot-starter-web *:spring-boot-starter-webmvc *:spring-boot-starter-webflux *:spring-boot-starter-jersey | http-api
*:spring-boot-starter-security *:spring-boot-starter-security-* *:spring-boot-starter-oauth2-* org.springframework.security:* | auth
*:spring-boot-starter-data-jpa *:spring-boot-starter-jdbc *:spring-boot-starter-jooq *:spring-boot-starter-data-jdbc *:spring-boot-starter-data-r2dbc | database
*:spring-boot-starter-data-mongodb* | database | mongo
*:spring-boot-starter-data-redis* | cache | redis
*:spring-boot-starter-data-elasticsearch | database | search
*:spring-boot-starter-cache | cache
*:spring-boot-starter-amqp | background-jobs | rabbit
*:spring-boot-starter-batch *:spring-boot-starter-quartz org.quartz-scheduler:* | background-jobs
org.springframework.kafka:* org.apache.kafka:* | background-jobs | kafka
*:spring-boot-starter-graphql com.graphql-java*:* | graphql
*:spring-boot-starter-websocket | websocket
*:spring-boot-starter-thymeleaf | browser-ui
org.springframework.boot *:spring-boot-starter-parent *:spring-boot-starter-validation *:spring-boot-starter-actuator *:spring-boot-dependencies org.springframework.modulith:* |
org.springframework.ai:* dev.langchain4j:* com.openai:* com.anthropic:* | llm
io.quarkus io.quarkus:quarkus-rest* io.quarkus:quarkus-resteasy* io.quarkus:quarkus-bom io.quarkus.platform:* | http-api
io.quarkus:quarkus-hibernate* io.quarkus:quarkus-jdbc* | database
io.quarkus:* |
io.micronaut.application io.micronaut:micronaut-http-server* io.micronaut.platform:* io.helidon*:* io.vertx:vertx-web* io.javalin:javalin* | http-api
io.micronaut*:* io.vertx:* |
io.ktor:ktor-server* io.ktor.plugin | http-api
io.ktor:ktor-client* | outbound-http
io.ktor:* |
org.hibernate*:* jakarta.persistence:* org.jooq:* org.mybatis*:* org.jetbrains.exposed:* org.flywaydb:* org.liquibase:* | database
org.postgresql:postgresql org.postgresql:r2dbc-postgresql | database | pg
com.mysql:* mysql:mysql-connector-java org.mariadb*:* | database | mysql
org.xerial:sqlite-jdbc | database | sqlite
com.microsoft.sqlserver:* | database | mssql
org.mongodb*:* | database | mongo
redis.clients:* io.lettuce:* org.redisson:* | cache | redis
com.rabbitmq:* | background-jobs | rabbit
co.elastic.clients:* org.elasticsearch*:* | database | search
software.amazon.awssdk:s3 com.amazonaws:aws-java-sdk-s3 io.minio:* | | s3
com.squareup.okhttp3:okhttp* com.squareup.retrofit2:retrofit org.apache.httpcomponents*:* *:spring-cloud-starter-openfeign | outbound-http
io.jsonwebtoken:* com.auth0:* com.nimbusds:* | auth
io.grpc:* | grpc
com.android.application com.android.library com.android.tools.build:gradle androidx.compose androidx.compose*:* com.google.dagger:hilt* com.google.dagger.hilt.android io.insert-koin:* org.jetbrains.compose | mobile-ui
androidx.room androidx.room:* | database | sqlite
''',
    'dotnet': '''
microsoft.net.sdk.web | http-api
microsoft.aspnetcore.components* microsoft.net.sdk.blazorwebassembly | browser-ui
microsoft.aspnetcore.authentication* microsoft.aspnetcore.identity* microsoft.identity.web* | auth
microsoft.aspnetcore.signalr* | websocket
microsoft.aspnetcore.mvc.testing microsoft.aspnetcore.testhost |
microsoft.aspnetcore.* | http-api
npgsql* | database | pg
microsoft.entityframeworkcore.sqlserver microsoft.data.sqlclient system.data.sqlclient | database | mssql
microsoft.entityframeworkcore.sqlite* microsoft.data.sqlite* | database | sqlite
pomelo.entityframeworkcore.mysql mysqlconnector mysql.* | database | mysql
microsoft.entityframeworkcore* dapper* | database
mongodb.driver* | database | mongo
stackexchange.redis* microsoft.extensions.caching.stackexchangeredis | cache | redis
confluent.kafka | background-jobs | kafka
rabbitmq.client | background-jobs | rabbit
awssdk.s3 | | s3
hangfire* masstransit* quartz* | background-jobs
grpc.* | grpc
hotchocolate* graphql* | graphql
refit* restsharp flurl* | outbound-http
microsoft.semantickernel* openai* azure.ai.openai* anthropic* microsoft.extensions.ai* modelcontextprotocol* | llm
stripe.net | money-or-stock
maui microsoft.maui* | mobile-ui
mediatr* fluentvalidation* polly* serilog* xunit* nunit* |
''',
    'swift': '''
vapor hummingbird | http-api
fluent | database
fluent-postgres-driver postgres-nio | database | pg
fluent-sqlite-driver grdb grdb.swift sqlite.swift | database | sqlite
redis | cache | redis
alamofire async-http-client | outbound-http
jwt jwt-kit | auth
grpc-swift* | grpc
swiftui uikit swift-composable-architecture | mobile-ui
swift-nio |
''',
    'dart': '''
flutter | mobile-ui
flutter_riverpod riverpod flutter_bloc bloc provider get_it go_router shared_preferences |
dio http | outbound-http
drift sqflite | database | sqlite
isar isar_* hive hive_* objectbox cloud_firestore | database
flutter_secure_storage firebase_auth google_sign_in local_auth | auth
firebase_* |
web_socket_channel | websocket
graphql graphql_flutter | graphql
grpc | grpc
shelf dart_frog serverpod | http-api
in_app_purchase flutter_stripe | money-or-stock
google_generative_ai | llm
''',
    'elixir': '''
phoenix bandit plug_cowboy | http-api
phoenix_live_view | browser-ui websocket
ecto ecto_sql ash | database
postgrex ash_postgres | database | pg
myxql | database | mysql
ecto_sqlite3 | database | sqlite
oban broadway | background-jobs
broadway_kafka | background-jobs | kafka
amqp broadway_rabbitmq | background-jobs | rabbit
absinthe | graphql
req finch tesla httpoison | outbound-http
redix | cache | redis
guardian pow ueberauth* argon2_elixir -bcrypt_elixir | auth
ex_aws_s3 | | s3
langchain | llm
stripity_stripe | money-or-stock
''',
    'cmake': '''
boost asio qt qt5 qt6 openssl libsodium protobuf |
grpc | grpc
curl libcurl | outbound-http
drogon crow pistache | http-api
sqlite3 | database | sqlite
postgresql libpq libpqxx | database | pg
''',
}
CATALOG['gradle'] = CATALOG['java']
for _eco in ('make', 'meson', 'conan', 'vcpkg'):
    CATALOG[_eco] = CATALOG['cmake']


def _compile_catalog():
    compiled = {}
    for eco, table in CATALOG.items():
        exact, globs, order = {}, [], 0
        for line in table.strip().splitlines():
            names, _, rest = line.partition('|')
            surfaces, _, data = rest.partition('|')
            for name in names.split():
                order += 1
                shown = not name.startswith('-')
                key = name.lstrip('-').lower()
                row = (order, tuple(surfaces.split()), _LABELS.get(data.strip()), shown)
                if '*' in key:
                    globs.append((re.compile(fnmatch.translate(key)), row))
                else:
                    exact.setdefault(key, row)
        compiled[eco] = (exact, globs)
    return compiled


_COMPILED = _compile_catalog()


@functools.lru_cache(maxsize=None)
def catalog_row(ecosystem, name):
    """(order, surfaces, data label, shown) for a known package, else None."""
    exact, globs = _COMPILED.get(ecosystem, ({}, []))
    name = name.lower()
    if name in exact:
        return exact[name]
    return next((row for pattern, row in globs if pattern.match(name)), None)


SURFACE_ORDER = '''http-api graphql grpc websocket database cache auth file-upload
 outbound-http background-jobs money-or-stock browser-ui mobile-ui llm docker ci
 infrastructure-as-code'''.split()
UNIT_CAP, COMMAND_CAP, SLOT_CAP, FRAMEWORK_CAP = 15, 60, 3, 12
MAX_FILE_BYTES = 512 * 1024
MAX_TOTAL_BYTES = 32 * 1024 * 1024
MAX_ENTRIES = 300000
MAX_WALK_DEPTH = 40
MAX_INDEX_BYTES = 32 * 1024 * 1024
SAMPLE_FILES, SAMPLE_BYTES = 400, 64 * 1024

# Oldest line that still gets community security fixes on 2026-12-23, from
# https://endoflife.date/api/<product>.json (checked that day). The site has no
# "java" product; Java uses eclipse-temurin, where 8 is still supported.
OLDEST_SUPPORTED = {
    'node': '22', 'python': '3.11', 'php': '8.2', 'ruby': '3.3', 'go': '1.26',
    'java': '8', 'dotnet': '10', 'django': '5.2', 'rails': '8.0',
    'laravel/framework': '12', 'spring-boot': '4.0', 'symfony': '5.4',
    'elixir': '1.16', 'kotlin': '2.4',
}


def clean(value):
    """Prevent filenames/manifest fields from injecting terminal controls."""
    return ''.join(c if not unicodedata.category(c).startswith('C') else
                   '\\u%04x' % ord(c) for c in str(value))


def numeric(value):
    match = re.search(r'(?<![\d.])(\d{1,6}(?:\.\d{1,6}){0,3})(?!\d|\.\d)', str(value))
    return tuple(int(p) for p in match.group(1).split('.')) if match else ()


def padded(parts):
    return tuple(parts) + (0,) * (4 - len(parts))


def usable_version(value):
    """False for tags such as lts-alpine3.20, whose number is not the runtime's."""
    return bool(re.match(r'^\s*[\^~<>=!]*\s*(?:[A-Za-z_]+-)*[vV]?\d', str(value)))


def support_status(value, floor):
    """'below' when every allowed release is under floor, 'allows' when only some are.

    '8' means "some 8.x", so it is not below 8.2; '^18' is below 22 but '>=18' merely
    allows old releases. An upper-only bound is not a pin and gives None.
    """
    text, lowest = str(value), numeric(floor)
    if not usable_version(text):
        return None
    states = []
    for alternative in re.split(r'\|\|?|\s+or\s+', text):
        bounds = re.findall(r'(>=|<=|!=|===?|~=|~>|>|<|\^|~|=)?\s*[vV]?(\d+(?:\.\d+)*)', alternative)
        if not bounds:
            continue
        low, high = None, None
        for index, (operator, number) in enumerate(bounds):
            if index and not operator:
                break  # "18 alpine", "3.12 2023-10-01": trailing words are not bounds.
            parts = tuple(int(p) for p in number.split('.')[:4])
            if operator in ('>=', '>'):
                low = parts
            elif operator in ('<', '<='):
                high = padded(parts)
            elif operator == '!=':
                continue
            else:
                low = parts
                upper = list(parts)
                if operator == '^':
                    position = next((i for i, n in enumerate(parts) if n), len(parts) - 1)
                elif operator in ('~', '~>', '~='):
                    position = max(0, len(parts) - 2) if operator != '~' or len(parts) > 2 else (
                        0 if len(parts) == 1 else 1)
                else:
                    position = len(parts) - 1
                upper = upper[:position + 1]
                upper[-1] += 1
                high = padded(tuple(upper))
        if low is None:
            return None
        if padded(low) >= padded(lowest):
            states.append('ok')
        elif high is not None and high <= padded(lowest):
            states.append('below')
        else:
            # "8" against 8.2 may well be the newest 8.x: not reported.
            states.append('allows' if high is None else 'ok')
    if not states:
        return None
    if all(s == 'below' for s in states):
        return 'below'
    return 'allows' if 'allows' in states and 'ok' not in states else None


def below_line(value, floor):
    return support_status(value, floor) == 'below'


def manifest_kind(rel):
    """(ecosystem, language) for a manifest path or name."""
    folder, _, name = rel.rpartition('/')
    if name in MANIFESTS:
        return MANIFESTS[name]
    if name.endswith('.txt') and (name.startswith('requirements') or
                                  folder.rsplit('/', 1)[-1] == 'requirements'):
        return ('python', 'Python')
    if name.endswith(('.csproj', '.sln', '.slnx')):
        return ('dotnet', 'C#')
    if name.endswith('.fsproj'):
        return ('dotnet', 'F#')
    if name.endswith('.xcodeproj'):
        return ('swift', 'Swift')
    return None


def unit_dir(rel):
    folder, _, name = rel.rpartition('/')
    if name.endswith('.txt') and folder.rsplit('/', 1)[-1] == 'requirements':
        folder = folder.rpartition('/')[0]
    return folder or '.'


@functools.lru_cache(maxsize=65536)
@functools.lru_cache(maxsize=65536)
def words(component):
    """Lower-case words of one path component: OrderController -> order, controller."""
    return frozenset(w.lower() for w in re.findall(r'[A-Z]+(?![a-z])|[A-Z]?[a-z0-9]+', component))


@functools.lru_cache(maxsize=65536)
def product_dir(folder):
    return not any(p in NON_PRODUCT for p in folder.lower().split('/'))


@functools.lru_cache(maxsize=65536)
def dir_words(folder):
    return frozenset().union(*[words(p) for p in folder.split('/')])


def is_product(rel):
    folder, _, name = rel.rpartition('/')
    return product_dir(folder) and not is_test_file(name)


TEST_NAME = re.compile(r'^[Tt]est_|^conftest\.|[._-](?:[Tt]ests?|[Ss]pec)\.\w+$|(?:Test|Tests|Spec|IT)\.\w+$')


@functools.lru_cache(maxsize=65536)
def is_test_file(name):
    return bool(TEST_NAME.search(name))


def redact(value):
    """Never print credentials embedded in a URL."""
    return re.sub(r'://[^/\s@"\']*@', '://***@', str(value))


def ignore_rules(text):
    """Compile .gitignore lines to (negative, directory_only, regex on the path below it)."""
    rules = []
    for line in text.splitlines():
        pattern = re.sub(r'(?<!\\)\s+$', '', line)
        if not pattern or pattern.startswith('#'):
            continue
        negative = pattern.startswith('!')
        pattern = pattern[1:] if negative else pattern
        directory_only = pattern.endswith('/')
        pattern = pattern.rstrip('/')
        if not pattern:
            continue
        # A slash anywhere but at the end ties the pattern to this directory.
        regex = '' if '/' in pattern else '(?:.*/)?'
        pattern = pattern.lstrip('/')
        for piece in re.split(r'(\*\*/|\*\*|\*|\?|\[[^\]/]+\]|\\.)', pattern):
            if piece.startswith('[') and piece.endswith(']') and len(piece) > 2:
                regex += '[' + ('^' + piece[2:-1] if piece[1] == '!' else piece[1:-1]).replace('\\', '\\\\') + ']'
            elif len(piece) == 2 and piece[0] == '\\':
                regex += re.escape(piece[1])
            else:
                regex += {'**/': '(?:.*/)?', '**': '.*', '*': '[^/]*', '?': '[^/]'}.get(piece, re.escape(piece))
        try:
            rules.append((negative, directory_only, re.compile(regex)))
        except re.error:
            continue
    return rules


def is_ignored(path, is_directory, rules_by_dir):
    """Last matching rule wins; an ignored parent directory covers its content."""
    parts = path.split('/')
    for count in range(1, len(parts) + 1):
        target, directory = '/'.join(parts[:count]), count < len(parts) or is_directory
        verdict = False
        for depth in range(count):
            base = '/'.join(parts[:depth])
            local = target[len(base) + 1:] if base else target
            for negative, directory_only, regex in rules_by_dir.get(base, ()):
                if (directory or not directory_only) and regex.fullmatch(local):
                    verdict = not negative
        if verdict:
            return True
    return False


class Scanner:
    def __init__(self, root, depth=5, max_files=60000):
        self.root = Path(root).resolve()
        self.depth, self.max_files = depth, max_files
        self.files, self.dirs, self.texts = {}, set(), {}
        self.bytes = 0
        self.limits, self.warnings = [], []
        self.truncated = False
        self._warning_keys = set()
        self.skipped = []
        self.ignores = {}
        self.symlinks = 0
        self.deep_manifests = 0
        self.parsed = {}
        self.sampled_bytes = 0

    def limit(self, message, truncated=False):
        self.truncated = self.truncated or truncated
        if message not in self.limits:
            self.limits.append(message)

    def warn(self, rule, path, message):
        key = (rule, str(path), message)
        if key not in self._warning_keys:
            self._warning_keys.add(key)
            self.warnings.append(dict(rule=rule, path=str(path), message=message))

    def _skip_reason(self, name, rel, parent_name, project_files):
        if name.startswith('.') and name not in HIDDEN_KEPT:
            return 'hidden'
        if (name in VENDORED and 'src' not in rel.split('/')) or (name in STATIC_LIBS and STATIC_ROOTS & set(rel.split('/')[:-1])):
            return 'vendored'
        if name in ('bin', 'obj') and project_files:
            return '.NET build output'
        if self.ignores and is_ignored(rel, True, self.ignores):
            return 'git-ignored'
        return None

    def _is_worktree(self, path):
        """A nested git worktree is another checkout of the same project."""
        try:
            info = os.lstat(path)
            if not stat.S_ISREG(info.st_mode) or info.st_size > 4096:
                return False
            with open(path, 'rb') as handle:
                return b'/worktrees/' in handle.read(4096)
        except OSError:
            return False

    def walk(self):
        """Breadth first, so a cap cuts the deepest files, not the project root."""
        pending, entries = collections.deque([('', 0)]), 0
        while pending:
            prefix, depth = pending.popleft()
            folder = str(self.root) + ('/' + prefix if prefix else '')
            try:
                with os.scandir(folder) as stream:
                    children = []
                    for child in stream:
                        entries += 1
                        if entries > MAX_ENTRIES:
                            break
                        children.append(child)
                children.sort(key=lambda e: e.name)
            except OSError:
                self.warn('I/O', prefix or '.', 'unreadable directory')
                continue
            names = {child.name for child in children}
            if depth and '.git' in names and self._is_worktree(folder + '/.git'):
                self.skipped.append((prefix, 'git worktree copies'))
                self.dirs.discard(prefix)
                continue
            if '.gitignore' in names:
                rules = ignore_rules(self.head(join_rel(prefix, '.gitignore'), MAX_FILE_BYTES))
                if rules:
                    self.ignores[prefix] = rules
            project_files = any(n.endswith(('.csproj', '.fsproj')) for n in names)
            parent_name = prefix.rsplit('/', 1)[-1]
            for child in children:
                name = child.name
                rel = prefix + '/' + name if prefix else name
                try:
                    if child.is_symlink():
                        self.symlinks += 1
                        continue
                    if child.is_dir(follow_symlinks=False):
                        if name.endswith('.xcodeproj'):
                            self._add(rel, 'xcode-project')
                            for inner in ('project.pbxproj', 'project.xcworkspace/xcshareddata/swiftpm/Package.resolved'):
                                if os.path.isfile(child.path + '/' + inner):
                                    self._add(rel + '/' + inner)
                            continue
                        if name in SKIP:
                            continue
                        reason = self._skip_reason(name, rel, parent_name, project_files)
                        if reason:
                            self.skipped.append((rel, reason))
                            continue
                        if manifest_kind(rel):
                            self.warn('parse', rel, 'manifest name is a directory')
                        self.dirs.add(rel)
                        if depth < MAX_WALK_DEPTH:
                            pending.append((rel, depth + 1))
                        else:
                            self.limit('directory depth cap reached (%d)' % MAX_WALK_DEPTH, True)
                    elif child.is_file(follow_symlinks=False):
                        if not self._add(rel):
                            return
                        if depth > self.depth and manifest_kind(rel):
                            self.deep_manifests += 1
                except OSError:
                    self.warn('I/O', rel, 'unreadable directory entry')
            if entries > MAX_ENTRIES:
                self.limit('entry cap reached (%d): counts below are partial' % MAX_ENTRIES, True)
                return

    def _add(self, rel, kind=None):
        if len(self.files) >= self.max_files:
            self.limit('file cap reached (%d): counts below are partial; raise --max-files' % self.max_files, True)
            return False
        self.files[rel] = kind
        return True

    def note_skips(self):
        if self.skipped:
            groups = collections.OrderedDict()
            for rel, reason in sorted(self.skipped, key=lambda s: (s[1], s[0])):
                groups.setdefault(reason, []).append(rel)
            for reason, paths in groups.items():
                self.limit('skipped (%s): %s' % (reason, some(paths, 4)))
        if self.symlinks:
            self.limit('symlinks skipped (%d, targets not read)' % self.symlinks)
        if self.deep_manifests:
            self.limit('manifests below depth %d, not listed as units: %d (raise --depth)' % (self.depth, self.deep_manifests))

    def _open(self, rel, size):
        """Bytes of a regular file, or None. O_NOFOLLOW and fstat reject swapped links/FIFOs."""
        flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0)
        fd = os.open(str(self.root) + '/' + rel, flags)
        with os.fdopen(fd, 'rb') as handle:
            info = os.fstat(handle.fileno())
            if not stat.S_ISREG(info.st_mode):
                return None, 0
            return handle.read(size), info.st_size

    def head(self, rel, size=4096):
        """The first bytes of a file as text, silently '' when unreadable or binary."""
        if rel in self.texts:
            return self.texts[rel][:size]
        try:
            raw, _ = self._open(rel, size)
        except OSError:
            return ''
        if not raw or b'\0' in raw:
            return ''
        return raw.decode('utf-8', errors='replace').lstrip('\ufeff')

    def read(self, rel):
        if rel in self.texts:
            return self.texts[rel]
        if rel not in self.files or self.files[rel] == 'xcode-project':
            return ''
        self.texts[rel] = ''
        cap = 8 * MAX_FILE_BYTES if rel.endswith('.pbxproj') else MAX_FILE_BYTES
        try:
            raw, size = self._open(rel, cap + 1)
        except OSError:
            self.warn('I/O', rel, 'unreadable file')
            return ''
        if raw is None:
            self.warn('I/O', rel, 'not a regular file')
            return ''
        if len(raw) > cap:
            self.limit('not read, larger than %d KB: %s' % (cap // 1024, rel), True)
            return ''
        if self.bytes + len(raw) > MAX_TOTAL_BYTES:
            self.limit('total byte cap reached (%d MB); some files were not read' % (MAX_TOTAL_BYTES >> 20), True)
            return ''
        self.bytes += len(raw)
        if b'\0' in raw:
            self.warn('parse', rel, 'binary file skipped')
            return ''
        self.texts[rel] = raw.decode('utf-8', errors='replace').lstrip('\ufeff')
        return self.texts[rel]


def some(items, cap):
    items = list(items)
    return ', '.join(items[:cap]) + (' (+%d more)' % (len(items) - cap) if len(items) > cap else '')


def strip_comment(line):
    """Remove a comment outside quoted literals without damaging URL fragments."""
    quoted, escaped = '', False
    for index, char in enumerate(line):
        if escaped:
            escaped = False
        elif char == '\\' and quoted == '"':
            escaped = True
        elif quoted:
            if char == quoted:
                quoted = ''
        elif char in ('"', "'"):
            quoted = char
        elif char == '#':
            return line[:index]
    return line


def split_outside(text, separator):
    """Split on a character that is outside quotes and brackets."""
    parts, quoted, depth, start = [], '', 0, 0
    for index, char in enumerate(text):
        if quoted:
            if char == quoted and text[index - 1:index] != '\\':
                quoted = ''
        elif char in ('"', "'"):
            quoted = char
        elif char in '[{':
            depth += 1
        elif char in ']}':
            depth -= 1
        elif char == separator and depth == 0:
            parts.append(text[start:index])
            start = index + 1
    parts.append(text[start:])
    return parts


def literal(value):
    value = value.strip()
    if value in ('true', 'false'):
        return value == 'true'
    if value.startswith('[') and value.endswith(']'):
        return [literal(v) for v in split_outside(value[1:-1], ',') if v.strip()]
    if value.startswith('{') and value.endswith('}'):
        table = {}
        for item in split_outside(value[1:-1], ','):
            if item.strip():
                assign(table, item)
        return table
    if len(value) >= 2 and value[0] == value[-1] == "'":
        return value[1:-1]
    try:
        return ast.literal_eval(value)
    except (ValueError, SyntaxError, MemoryError, RecursionError):
        return value.strip('"\'')


def assign(table, statement):
    pieces = split_outside(statement, '=')
    if len(pieces) < 2:
        raise ValueError('expected TOML key/value')
    keys = [k.strip().strip('"\'') for k in split_outside(pieces[0], '.')]
    for key in keys[:-1]:
        table = table.setdefault(key, {})
        if not isinstance(table, dict):
            raise ValueError('conflicting TOML keys')
    table[keys[-1]] = literal('='.join(pieces[1:]))


def one_line_string(match):
    body, raw = match.group(0)[3:-3], match.group(0)[0] == "'"
    body = body[1:] if body.startswith('\n') else body
    if not raw:
        body = re.sub(r'\\\n\s*', '', body)
    else:
        body = body.replace('\\', '\\\\')
    return '"' + re.sub(r'(?<!\\)"', r'\"', body).replace('\n', '\\n') + '"'


def tolerant_toml(text):
    """Small TOML subset for Python 3.8-3.10: tables, pairs, arrays, inline tables."""
    text = re.sub(r'"""(?:\\.|[^\\])*?"""' + r"|'''.*?'''", one_line_string, text, flags=re.S)
    result, statement = {}, ''
    table = result
    for line in text.splitlines():
        line = strip_comment(line).strip()
        if not line:
            continue
        statement = (statement + ' ' + line).strip()
        bare = re.sub(r'"(?:\\.|[^"\\])*"|\'[^\']*\'', '', statement)
        header = re.match(r'^\[', statement) and '=' not in bare
        if not header and (bare.count('[') > bare.count(']') or bare.count('{') > bare.count('}')):
            continue
        line, statement = statement, ''
        if header:
            if not line.endswith(']'):
                raise ValueError('unterminated TOML table header')
            table = result
            keys = [str(literal(k)) if k.strip()[:1] in ('"', "'") else k.strip() for k in split_outside(line.strip('[] '), '.')]
            for index, key in enumerate(keys):
                child = table.setdefault(key, {})
                if line.startswith('[[') and index == len(keys) - 1:
                    child = table[key] = {}  # Arrays of tables: the last one is enough here.
                if not isinstance(child, dict):
                    raise ValueError('conflicting TOML tables')
                table = child
        else:
            assign(table, line)
    if statement:
        raise ValueError('unterminated TOML array')
    return result


def parse_data(scan, rel, kind):
    if rel in scan.parsed:
        return scan.parsed[rel]
    scan.parsed[rel] = {}
    text = scan.read(rel)
    if not text.strip():
        if rel in scan.texts and not any(rel in l for l in scan.limits) and not any(w['path'] == rel for w in scan.warnings):
            scan.warn('parse', rel, 'empty %s manifest' % kind.upper())
        return {}
    try:
        obj = json.loads(text) if kind == 'json' else (
            tomllib.loads(text) if tomllib else tolerant_toml(text))
        if not isinstance(obj, dict):
            raise ValueError('expected an object/table')
        scan.parsed[rel] = obj
    except (ValueError, TypeError, RecursionError, OverflowError):
        scan.warn('parse', rel, 'invalid %s manifest' % kind.upper())
    return scan.parsed[rel]


def table(obj, *keys):
    """A nested table, or {} when any level is absent or has another type."""
    for key in keys:
        obj = obj.get(key) if isinstance(obj, dict) else None
    return obj if isinstance(obj, dict) else {}


def ancestors(directory):
    path = '' if directory in ('', '.') else directory
    while True:
        yield path
        if not path:
            break
        path = path.rpartition('/')[0]


def join_rel(directory, name):
    return (directory + '/' if directory and directory != '.' else '') + name


def dependency_version(value):
    if isinstance(value, dict):
        value = value.get('version') or next(('(%s)' % k for k in ('workspace', 'path', 'git', 'url') if k in value), '*')
    value = str(value).strip()
    if '://' in value or value.startswith(('git@', '@ ')):
        return '(git/url)'
    return redact(value) or '*'


def python_requirements(text):
    for line in re.sub(r'\\\s*\n', ' ', text).splitlines():
        line = line.strip().strip('"\',')
        if not line or line.startswith(('#', '-', '[', '.', '/')):
            continue
        match = re.match(r'([A-Za-z0-9][A-Za-z0-9_.-]*)\s*(?:\[[^]]*\])?\s*(.*)', line)
        if not match or match.group(2)[:1] in ('+', ':', '/'):
            continue
        rest = re.split(r'\s--|;|\s#', match.group(2))[0].strip('"\', ()')
        yield re.sub(r'[-_.]+', '-', match.group(1).lower()), re.sub(r'\s+', '', rest) if rest[:1] != '@' else '(git/url)'


def parse_xml(scan, rel):
    if ('xml', rel) in scan.parsed:
        return scan.parsed['xml', rel]
    scan.parsed['xml', rel] = None
    text = scan.read(rel)
    if not text.strip():
        if rel in scan.texts and not any(rel in l for l in scan.limits):
            scan.warn('parse', rel, 'empty XML manifest')
        return None
    # No DTD/entities, even if ElementTree normally refuses external entities.
    if re.search(r'<!\s*(?:DOCTYPE|ENTITY)', text, re.I):
        scan.warn('parse', rel, 'XML DTD/entities skipped')
        return None
    try:
        doc = ET.fromstring(re.sub(r'^\s*<\?xml.*?\?>', '', text, count=1, flags=re.S))
    except (ET.ParseError, ValueError, RecursionError):
        scan.warn('parse', rel, 'invalid XML manifest')
        return None
    for element in doc.iter():
        element.tag = str(element.tag).split('}')[-1]
    scan.parsed['xml', rel] = doc
    return doc


def yaml_lines_valid(text):
    """Check basic literal structure; this is deliberately not a YAML loader."""
    stack, block = [], None
    for line in text.splitlines():
        indent = len(line) - len(line.lstrip())
        if block is not None:
            if not line.strip() or indent > block:
                continue
            block = None
        if '\t' in line[:indent]:
            return False
        value = strip_comment(line).strip()
        if not value or value in ('---', '...'):
            continue
        scalar = re.sub(r'^(?:-\s+)?[\w."\'-]+:\s*', '', value)
        if re.match(r'^[|>][+-]?\d*$', scalar):
            block = indent
            continue
        # A plain scalar may contain quotes and brackets: it's [literally] text.
        if not stack and scalar[:1] not in ('"', "'", '[', '{'):
            continue
        quoted, escaped = '', False
        for char in scalar:
            if escaped:
                escaped = False
            elif char == '\\' and quoted == '"':
                escaped = True
            elif quoted:
                if char == quoted:
                    quoted = ''
            elif char in ('"', "'"):
                quoted = char
            elif char in '[{':
                stack.append(char)
            elif char in ']}':
                if not stack or stack.pop() != {']': '[', '}': '{'}[char]:
                    return False
        if quoted:
            return False
    return not stack


SLOTS = ['install', 'build', 'run / dev', 'test', 'lint', 'typecheck', 'format', 'audit']
SLOT_WORDS = {
    'install': 'install', 'bootstrap': 'install', 'setup': 'install', 'sync': 'install',
    'build': 'build', 'compile': 'build', 'assemble': 'build', 'package': 'build',
    'dev': 'run / dev', 'develop': 'run / dev', 'start': 'run / dev', 'run': 'run / dev',
    'serve': 'run / dev', 'server': 'run / dev',
    'test': 'test', 'tests': 'test', 'spec': 'test', 'pytest': 'test', 'phpunit': 'test',
    'e2e': 'test', 'unit': 'test', 'integration': 'test',
    'lint': 'lint', 'linter': 'lint', 'eslint': 'lint', 'ruff': 'lint', 'clippy': 'lint', 'vet': 'lint',
    'phpstan': 'lint', 'analyse': 'lint', 'analyze': 'lint', 'rubocop': 'lint',
    'typecheck': 'typecheck', 'types': 'typecheck', 'mypy': 'typecheck', 'pyright': 'typecheck', 'tsc': 'typecheck',
    'format': 'format', 'fmt': 'format', 'prettier': 'format',
    'audit': 'audit', 'security': 'audit',
}
# "test:watch" never returns, "dev:down" stops the thing and "test-init" is preparation.
NOT_A_TASK = set('''down stop kill clean reset init seed env watch update record open ui
 logs log restart destroy remove uninstall teardown prepare hook help'''.split())


def command_slot(name):
    if re.match(r'^(?:type|types)[-_:]?check|^check[-_:]types?$', name, re.I):
        return 'typecheck'
    parts = [p for p in re.split(r'[:_./-]', name.lower()) if p]
    if not parts or NOT_A_TASK & set(parts[1:]):
        return None
    if parts[0] == 'check':
        return 'test' if len(parts) == 1 else SLOT_WORDS.get(parts[1])
    return SLOT_WORDS.get(parts[0])


def add_command(report, unit, slot, command, source, default=False):
    command = re.sub(r'^(npm|pnpm|yarn) run (test|start)(?=$|\s)', r'\1 \2', redact(command))
    index = report.setdefault('_command_index', {})
    entry = index.get((unit, slot, command))
    if entry is None:
        entry = index[unit, slot, command] = dict(unit=unit, slot=slot, command=command, source=source, default=default)
        report['commands'].append(entry)
    elif not default and source not in entry['source'].split(', '):
        entry.update(source=source if entry['default'] else entry['source'] + ', ' + source, default=False)
    if not default:
        report.setdefault('_defined_slots', set()).add((unit, slot))


def add_version(report, name, value, rel):
    if value is None or isinstance(value, (list, dict, bool)):
        return
    value = redact(value).strip().strip('"\'')
    if name == 'java' and re.match(r'^1\.[1-8](?:\D|$)', value):
        value = value[2:]
    if value and '${' not in value and value != '*':
        item = dict(name=name, version=value, file=rel)
        if item not in report['versions']:
            report['versions'].append(item)


def add_dep(unit, ecosystem, name, version, rel):
    if ecosystem == 'rust' and isinstance(version, dict) and isinstance(version.get('package'), str):
        name = version['package']
    if not isinstance(name, str) or not name:
        return
    lowered = name.lower()
    if ecosystem == 'python':
        name = lowered = re.sub(r'[-_.]+', '-', lowered)
    row = catalog_row(ecosystem, lowered)
    unit['_dep_count'] += 1
    unit['_deps'].setdefault((ecosystem, lowered), row)
    if isinstance(version, dict) and isinstance(version.get('features'), list):
        for feature in version['features']:
            label = {'postgres': PG, 'mysql': MY, 'sqlite': LITE, 'mongodb': MONGO, 'redis': REDIS}.get(str(feature).lower())
            if label and row:
                unit['_data'].add(label)
    if not row or not row[3]:
        return
    entry = dict(name=name, version=dependency_version(version), file=rel, _order=(ecosystem, row[0]))
    for known in unit['frameworks']:
        if known['name'].lower() == lowered and (known['file'] == rel or '*' in (known['version'], entry['version']) or
                                                 known['version'] == entry['version']):
            if known['version'] == '*' and entry['version'] != '*':
                known.update(entry)
            return
    unit['frameworks'].append(entry)


def package_manager(scan, directory):
    """(manager, version, manifest) from the nearest packageManager field."""
    for parent in ancestors(directory):
        rel = join_rel(parent, 'package.json')
        if rel in scan.files:
            pin = parse_data(scan, rel, 'json').get('packageManager')
            name, _, version = pin.partition('@') if isinstance(pin, str) else ('', '', '')
            if name in ('npm', 'pnpm', 'yarn', 'bun'):
                return name, version.partition('+')[0], rel
    return None, '', ''


def manager_for(scan, directory, ecosystem):
    requested = package_manager(scan, directory)[0] if ecosystem == 'node' else None
    for parent in ancestors(directory):
        for name, manager in LOCKS.get(ecosystem, []):
            rel = join_rel(parent, name)
            if rel in scan.files and requested in (None, manager):
                return dict(ecosystem=ecosystem, manager=manager, lockfile=rel)
        if parent == '' and ecosystem == 'swift':
            nested = sorted(f for f in scan.files if f.endswith('.xcodeproj/project.xcworkspace/xcshareddata/swiftpm/Package.resolved')
                            and f.startswith(join_rel(directory, '')))
            if nested:
                return dict(ecosystem=ecosystem, manager='swift', lockfile=nested[0])
    if ecosystem == 'python':
        # pip-compile and "uv pip compile" write a complete, pinned requirements file.
        for rel in sorted(f for f in scan.files if unit_dir(f) == directory and f.endswith('.txt') and manifest_kind(f)):
            if re.search(r'--hash=|autogenerated by (?:pip-compile|uv)', scan.head(rel, 8192)):
                return dict(ecosystem=ecosystem, manager='pip', lockfile=rel)
    return dict(ecosystem=ecosystem, manager=requested or MANAGERS[ecosystem], lockfile=None)


def quote(value):
    return shlex.quote(str(value))


def script_command(manager, script):
    if script in ('test', 'start') and manager != 'bun':
        return '%s %s' % (manager, script)
    return '%s run %s' % (manager, quote(script))


def parse_node(scan, report, unit, rel, dep, ver, cmd, manager):
    obj = parse_data(scan, rel, 'json')
    if isinstance(obj.get('name'), str) and catalog_row('node', obj['name']):
        dep(obj['name'], obj.get('version', '*'))
        unit['_dep_count'] -= 1
    catalog = {}
    for tbl in ('dependencies', 'devDependencies', 'peerDependencies', 'optionalDependencies'):
        for n, v in table(obj, tbl).items():
            if isinstance(v, str) and v.startswith('catalog:'):
                catalog = catalog or pnpm_catalog(scan, unit['path'])
                v = catalog.get(n, '*')
            elif isinstance(v, str) and v.startswith('workspace:'):
                v = '(workspace)'
            dep(n, v)
    for n, v in sorted(table(obj, 'engines').items()):
        ver(n, v)
    pin, version, source = package_manager(scan, unit['path'])
    if pin and source == rel:
        ver(pin, version)
    scripts = {k: v for k, v in table(obj, 'scripts').items() if isinstance(v, str)}
    unit['_scripts'] = set(scripts)
    for script, body in sorted(scripts.items()):
        slot = command_slot(script)
        if slot is None and script in ('prod', 'production') and re.search(r'\b(?:webpack|vite build|mix|rollup)\b|npm run prod', body):
            slot = 'build'
        if slot == 'test' and 'no test specified' in body.lower():
            scan.warn('verification gap', rel, 'the test script is the "no test specified" placeholder')
            continue
        slots = {slot} if slot else set()
        if re.match(r'^check(?:[:_-]|$)', script):
            slots = ci_slots(body) or slots
        for actual in sorted(slots):
            cmd(actual, script_command(manager, script))
    if obj.get('workspaces'):
        unit['_workspace'].add('node')
    deployed = any(join_rel(unit['path'], n) in scan.files for n in ('serverless.yml', 'serverless.ts', 'Dockerfile', 'vercel.json', 'wrangler.toml'))
    unit['_library'] = not obj.get('private') and not deployed and 'start' not in scripts and bool(
        set(obj) & {'exports', 'files', 'publishConfig', 'types', 'module'})


def pnpm_catalog(scan, directory):
    for parent in ancestors(directory):
        text = scan.read(join_rel(parent, 'pnpm-workspace.yaml'))
        block = re.search(r'^catalog:[^\S\n]*\n((?:[ \t]+.*\n?|\n)*)', text, re.M)
        if block:
            return {k.strip('"\''): v.strip('"\'') for k, v in
                    re.findall(r'^\s+(["\']?[@\w./-]+["\']?):\s*([^\s#]+)', block[1], re.M)}
    return {}


def parse_cargo(scan, report, unit, rel, dep, ver):
    obj = parse_data(scan, rel, 'toml')
    package, workspace = table(obj, 'package'), obj.get('workspace')
    if isinstance(package.get('name'), str) and catalog_row('rust', package['name']):
        dep(package['name'], package.get('version', '*') if isinstance(package.get('version'), str) else '*')
        unit['_dep_count'] -= 1
    ver('rust', package.get('rust-version'))
    ver('rust edition', package.get('edition'))
    if isinstance(workspace, dict) and 'members' in workspace:
        unit['_workspace'].add('rust')
        ver('rust', table(workspace, 'package').get('rust-version'))
        ver('rust edition', table(workspace, 'package').get('edition'))
    shared = {}
    for parent in ancestors(unit['path']):
        root = join_rel(parent, 'Cargo.toml')
        if root in scan.files:
            shared = table(parse_data(scan, root, 'toml'), 'workspace', 'dependencies')
            if shared:
                break
    tables = [obj] + [t for t in table(obj, 'target').values() if isinstance(t, dict)]
    if isinstance(workspace, dict):
        tables.append(workspace)
    for tbl in tables:
        for key in ('dependencies', 'dev-dependencies', 'build-dependencies'):
            for n, v in table(tbl, key).items():
                if isinstance(v, dict) and v.get('workspace') is True:
                    base = shared.get(n, '*')
                    base = dict(base) if isinstance(base, dict) else dict(version=base)
                    base['features'] = list(base.get('features') or []) + list(v.get('features') or [])
                    v = base
                dep(n, v)
    unit['_library'] = join_rel(unit['path'], 'src/lib.rs') in scan.files and join_rel(unit['path'], 'src/main.rs') not in scan.files


PYTHON_TOOL_FILES = {'pytest.ini': 'pytest', 'tox.ini': 'tox', 'noxfile.py': 'nox', 'mypy.ini': 'mypy',
                     '.mypy.ini': 'mypy', 'ruff.toml': 'ruff', '.ruff.toml': 'ruff', '.flake8': 'flake8',
                     'pyrightconfig.json': 'pyright'}
PYTHON_TOOLS = [('pytest', 'test', 'pytest'), ('ruff', 'lint', 'ruff check .'), ('flake8', 'lint', 'flake8'),
                ('mypy', 'typecheck', 'mypy .'), ('pyright', 'typecheck', 'pyright'), ('tox', 'test', 'tox'),
                ('nox', 'test', 'nox'), ('ruff', 'format', 'ruff format --check .'), ('black', 'format', 'black --check .')]


def python_prefix(manager):
    return {'uv': 'uv run ', 'poetry': 'poetry run ', 'pdm': 'pdm run ', 'pipenv': 'pipenv run '}.get(manager, 'python3 -m ')


def parse_python(scan, report, unit, rel, name, dep, ver, cmd, manager):
    tools = set()
    if name in ('pyproject.toml', 'Pipfile'):
        obj = parse_data(scan, rel, 'toml')
        if name == 'Pipfile':
            for tbl in ('packages', 'dev-packages'):
                for n, v in table(obj, tbl).items():
                    dep(n, v)
            for n, v in table(obj, 'requires').items():
                if n.startswith('python'):
                    ver('python', v)
        project = table(obj, 'project')
        ver('python', project.get('requires-python'))
        groups = [project.get('dependencies')] + list(table(project, 'optional-dependencies').values())
        groups += list(table(obj, 'dependency-groups').values()) + [table(obj, 'tool', 'uv').get('dev-dependencies')]
        for group in groups:
            for requirement in group if isinstance(group, list) else []:
                if isinstance(requirement, str):
                    for n, v in python_requirements(requirement):
                        dep(n, v or '*')
        poetry = table(obj, 'tool', 'poetry')
        tables = [table(poetry, 'dependencies'), table(poetry, 'dev-dependencies')]
        tables += [table(g, 'dependencies') for g in table(poetry, 'group').values()]
        for values in tables:
            for n, v in values.items():
                if n.lower() == 'python':
                    ver('python', v)
                else:
                    dep(n, v)
        tools = set(table(obj, 'tool'))
        unit['_library'] = unit['_library'] or bool(project.get('name') and obj.get('build-system'))
    elif name == 'setup.py':
        # AST literals only: never import setup.py or run setuptools.
        try:
            nodes = list(ast.walk(ast.parse(scan.read(rel))))
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            scan.warn('parse', rel, 'invalid Python manifest')
            return
        for node in nodes:
            if isinstance(node, ast.keyword) and node.arg in ('install_requires', 'extras_require', 'python_requires'):
                try:
                    value = ast.literal_eval(node.value)
                except (ValueError, TypeError, SyntaxError, MemoryError, RecursionError):
                    continue
                if node.arg == 'python_requires':
                    ver('python', value)
                    continue
                for group in value.values() if isinstance(value, dict) else [value]:
                    if isinstance(group, (list, tuple)):
                        for n, v in python_requirements('\n'.join(str(x) for x in group)):
                            dep(n, v or '*')
        unit['_library'] = True
    elif name == 'setup.cfg':
        parser = configparser.RawConfigParser(strict=False, allow_no_value=True)
        try:
            parser.read_string(scan.read(rel))
        except (configparser.Error, ValueError):
            scan.warn('parse', rel, 'invalid setup.cfg')
            return
        if parser.has_section('options'):
            ver('python', parser.get('options', 'python_requires', fallback=None))
            blocks = [parser.get('options', 'install_requires', fallback='') or '']
            if parser.has_section('options.extras_require'):
                blocks += [v or '' for _, v in parser.items('options.extras_require')]
            for n, v in python_requirements('\n'.join(blocks)):
                dep(n, v or '*')
        tools = {s.replace('tool:', '').split('-')[0] for s in parser.sections()}
    else:
        for n, v in python_requirements(scan.read(rel)):
            dep(n, v or '*')
    for key, slot, action in PYTHON_TOOLS:
        if key in tools:
            cmd(slot, python_prefix(manager) + action)


def xml_versions(scan, directory, name):
    """Central NuGet versions (Directory.Packages.props) from the nearest ancestor."""
    for parent in ancestors(directory):
        rel = join_rel(parent, name)
        if rel in scan.files:
            doc = parse_xml(scan, rel)
            return {} if doc is None else {
                i.get('Include', '').lower(): i.get('Version', '') for i in doc.iter() if i.tag == 'PackageVersion'}
    return {}


def maven_properties(scan, directory):
    """Properties of this pom and of the poms above it (nearest wins)."""
    props = {}
    for parent in ancestors(directory):
        doc = parse_xml(scan, join_rel(parent, 'pom.xml')) if join_rel(parent, 'pom.xml') in scan.files else None
        if doc is None:
            continue
        for block in doc.findall('properties'):
            for item in block:
                if item.text and item.text.strip():
                    props.setdefault(item.tag, item.text.strip())
        for tag, value in (('project.version', doc.findtext('version')), ('revision', None)):
            if value:
                props.setdefault(tag, value.strip())
        for item in doc.findall('parent'):
            if item.findtext('artifactId') == 'spring-boot-starter-parent':
                props.setdefault('_boot', (item.findtext('version') or '').strip())
        for item in doc.iter():
            if item.tag in ('dependency', 'plugin') and item.findtext('artifactId') in ('spring-boot-dependencies', 'spring-boot-maven-plugin') and item.findtext('version'):
                props.setdefault('_boot', item.findtext('version').strip())
    return props


def substitute(value, props):
    for _ in range(4):
        value, count = re.subn(r'\$\{([^}]+)\}', lambda m: props.get(m[1], m[0]), value)
        if not count:
            break
    return value


def parse_pom(scan, report, unit, rel, dep, ver):
    doc = parse_xml(scan, rel)
    if doc is None:
        return
    props = maven_properties(scan, unit['path'])
    own = {i.tag for b in doc.findall('properties') for i in b}
    for tag in ('java.version', 'maven.compiler.release', 'maven.compiler.source'):
        if tag in own:
            ver('java', substitute(props[tag], props) if tag in props else None)
    for item in doc.iter():
        if item.tag in ('dependency', 'parent', 'plugin'):
            group, artifact, version = ((item.findtext(t) or '').strip() for t in ('groupId', 'artifactId', 'version'))
            if artifact:
                version = substitute(version, props)
                if not version and group == 'org.springframework.boot':
                    version = substitute(props.get('_boot', ''), props)
                dep(group + ':' + artifact, version if version and '${' not in version else '*')
            if artifact == 'maven-compiler-plugin':
                for tag in ('release', 'source'):
                    ver('java', substitute(item.findtext('configuration/' + tag) or '', props))
    if doc.find('modules') is not None:
        unit['_workspace'].add('java')


def parse_dotnet(scan, report, unit, rel, dep, ver):
    if rel.endswith(('.sln', '.slnx')):
        unit['_workspace'].add('dotnet')
        return
    doc = parse_xml(scan, rel)
    if doc is None:
        return
    central = xml_versions(scan, unit['path'], 'Directory.Packages.props')
    sdk = doc.attrib.get('Sdk', '')
    if sdk.startswith(('Microsoft.NET.Sdk.Web', 'Microsoft.NET.Sdk.BlazorWebAssembly')):
        dep(sdk.split('/')[0], '*')
    for item in doc.iter():
        if item.tag == 'PackageReference':
            name = item.get('Include') or item.get('Update') or ''
            dep(name, item.get('VersionOverride') or item.get('Version') or item.findtext('Version') or central.get(name.lower()) or '*')
        elif item.tag == 'PackageVersion':
            dep(item.get('Include') or '', item.get('Version') or '*')
        elif item.tag == 'FrameworkReference' and item.get('Include') == 'Microsoft.AspNetCore.App':
            dep('Microsoft.AspNetCore.App', '*')
        elif item.tag == 'UseMaui' and (item.text or '').strip().lower() == 'true':
            dep('MAUI', '*')
    dotnet_targets(doc, ver)


def dotnet_targets(doc, ver):
    for item in doc.iter():
        if item.tag in ('TargetFramework', 'TargetFrameworks') and item.text:
            for target in item.text.split(';'):
                match = re.match(r'^\s*net(?:coreapp)?(\d+\.\d+)', target)
                if match:
                    ver('dotnet', match[1])
                else:
                    ver('dotnet target', target)


def gradle_catalog(scan, directory):
    """gradle/libs.versions.toml: accessor -> (id, version) for libraries and plugins."""
    for parent in ancestors(directory):
        rel = join_rel(parent, 'gradle/libs.versions.toml')
        if rel not in scan.files:
            continue
        obj = parse_data(scan, rel, 'toml')
        versions, result = table(obj, 'versions'), {}
        for section, prefix in (('libraries', 'libs.'), ('plugins', 'libs.plugins.')):
            for alias, value in table(obj, section).items():
                if isinstance(value, str):
                    ident, _, version = value.rpartition(':')
                else:
                    value = value if isinstance(value, dict) else {}
                    ident = value.get('module') or value.get('id') or '%s:%s' % (value.get('group', ''), value.get('name', ''))
                    version = value.get('version', '*')
                    if isinstance(version, dict):
                        version = versions.get(version.get('ref'), version.get('strictly', '*'))
                    if isinstance(version, dict):
                        version = version.get('strictly') or version.get('require') or '*'
                result[prefix + re.sub(r'[-_]', '.', alias)] = (str(ident), str(version or '*'))
        return result
    return {}


def parse_gradle(scan, report, unit, rel, dep, ver, cmd, gradlew):
    text = re.sub(r'(?m)(?<![:"\'])//.*$|/\*.*?\*/', '', scan.read(rel))
    if rel.rpartition('/')[2].startswith('settings.'):
        if re.search(r'^\s*include\b', text, re.M):
            unit['_workspace'].add('gradle')
    props = {}
    for parent in ancestors(unit['path']):
        name = join_rel(parent, 'gradle.properties')
        for k, v in re.findall(r'^\s*([\w.]+)\s*=\s*(\S+)', scan.read(name) if name in scan.files else '', re.M):
            props.setdefault(k, v)
    for k, v in re.findall(r'''(?:def|val|ext\.|extra\[["']|set\(["'])?\s*\b([A-Za-z_][\w.]*)["'\])]*\s*(?:=|,|by extra\()\s*["']([\d][\w.+-]*)["']''', text):
        props.setdefault(k, v)

    def value(version):
        version = re.sub(r'\$\{?([\w.]+)\}?', lambda m: props.get(m[1], props.get(m[1].split('.')[-1], m[0])), version)
        return version if version and '$' not in version else '*'

    boot = re.search(r'''org\.springframework\.boot["']\s*\)?\s*version\s*\(?["']([^"']+)''', text)
    catalog = gradle_catalog(scan, unit['path'])
    boot = value(boot[1]) if boot else next((v for i, v in catalog.values() if i == 'org.springframework.boot'), '*')
    for g, n, v in re.findall(r'''["']([\w.-]+\.[\w.-]+|junit|mysql):([\w.-]+)(?::([^"'@:]+))?(?::[^"']*)?["']''', text):
        dep(g + ':' + n, value(v) if v else boot if g == 'org.springframework.boot' else '*')
    for g, n, v in re.findall(r'''group:\s*["']([^"']+)["'],\s*name:\s*["']([^"']+)["'](?:,\s*version:\s*["']([^"']+)["'])?''', text):
        dep(g + ':' + n, value(v) if v else '*')
    for call, n, v in re.findall(r'''\b(id|kotlin)\s*\(?\s*["']([^"']+)["']\s*\)?(?:\s*version\s*\(?\s*["']([^"']+)["'])?''', text):
        dep(n, value(v) if v else '*')
        if v and (n.startswith('org.jetbrains.kotlin') or (call == 'kotlin' and n in ('jvm', 'multiplatform', 'android'))):
            ver('kotlin', value(v))
    for accessor in re.findall(r'\b(libs(?:\.\w+)+)', text):
        ident, version = catalog.get(accessor, (None, None))
        if ident:
            dep(ident, version if version != '*' or not ident.startswith('org.springframework.boot:') else boot)
            if ident.startswith('org.jetbrains.kotlin.') or ident == 'org.jetbrains.kotlin:kotlin-gradle-plugin':
                ver('kotlin', version)
    if re.search(r'compose\s*(?:=\s*true|\{)', text) and 'android' in text:
        dep('androidx.compose', '*')
    for v in re.findall(r'(?:JavaLanguageVersion\.of|jvmToolchain)\s*\(\s*(\d+)', text):
        ver('java', v)
    if 'languageVersion' not in text and 'jvmToolchain' not in text:
        for v in re.findall(r'''(?:source|target)Compatibility\s*=?\s*(?:JavaVersion\.VERSION_)?["']?(\d+(?:[._]\d+)?)''', text):
            ver('java', v.replace('_', '.'))
    if re.search(r'''\bjava(?:-library)?\b|\bapplication\b|kotlin|com\.android\.|libs\.plugins|spring''', text):
        unit['_gradle_code'] = True
    for task in re.findall(r'''(?:tasks\.register(?:<\w+>)?\s*\(\s*["']|^\s*task\s+)([\w-]+)''', text, re.M):
        slot = SLOT_WORDS.get(re.split(r'(?=[A-Z])|[-_]', task)[0].lower())
        if slot:
            cmd(slot, gradlew + ' ' + quote(task))


def parse_pubspec(scan, report, unit, rel, dep, ver):
    text = scan.read(rel)
    if not text.strip() or not yaml_lines_valid(text) or not re.search(r'^[\w-]+:', text, re.M):
        scan.warn('parse', rel, 'invalid YAML manifest')
        return
    section = ''
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith('#'):
            continue
        top = re.match(r'^([\w-]+):\s*(.*)', line)
        if top:
            section = top[1]
            if section == 'workspace':
                unit['_workspace'].add('dart')
            continue
        match = re.match(r'^ {1,4}([\w-]+):\s*(.*)', line)
        nested = re.match(r'^\s+(sdk|path|git|version|hosted):\s*(.*)', line)
        if section in ('dependencies', 'dev_dependencies') and nested and unit.get('_pub_last'):
            name, indent = unit['_pub_last']
            if len(line) - len(line.lstrip()) > indent:
                if nested[1] == 'version':
                    dep(name, nested[2].split(' #')[0].strip('"\' '))
                continue
        if match:
            key, value = match[1], match[2].split(' #')[0].strip('"\' ')
            if section == 'environment':
                ver('flutter' if key == 'flutter' else 'dart', value)
            elif section in ('dependencies', 'dev_dependencies'):
                unit['_pub_last'] = (key, len(line) - len(line.lstrip()))
                dep(key, value or '*')
    unit.pop('_pub_last', None)


def ruby_block(text, header):
    """The body of a Ruby/Elixir "header ... do ... end" at the header's indentation."""
    match = re.search(r'^([ \t]*)' + header + r'[^\n]*\bdo\b[^\n]*\n(.*?)^\1end\b', text, re.M | re.S)
    if match:
        return match[2]
    match = re.search(r'^[ \t]*' + header + r'[^\n]*,\s*do:(.*?)(?=^[ \t]*defp?\b|\Z)', text, re.M | re.S)
    return match[1] if match else ''


def parse_mix(scan, report, unit, rel, dep, ver, cmd):
    text = re.sub(r'(?m)^\s*#.*$', '', scan.read(rel))
    if not text.strip():
        scan.warn('parse', rel, 'empty mix.exs')
        return
    for n, v in re.findall(r'''\{:(\w+)\s*(?:,\s*["']([^"']+)["'])?''', ruby_block(text, r'defp?\s+deps\b')):
        dep(n, v or '*')
    for v in re.findall(r'''\belixir:\s*["']([^"']+)["']''', text):
        ver('elixir', v)
    if re.search(r'\bapps_path:', text):
        unit['_workspace'].add('elixir')
    for quoted, plain in re.findall(r'''(?:["']([^"'\s]+)["']|\b([\w.]+)):\s*(?:\[|&)''', ruby_block(text, r'defp?\s+aliases\b')):
        slot = command_slot(quoted or plain)
        if slot:
            cmd(slot, 'mix ' + quote(quoted or plain))


def parse_swift(scan, report, unit, rel, dep, ver):
    if rel.endswith('.xcodeproj'):
        text = scan.read(rel + '/project.pbxproj')
        for url, body in re.findall(r'repositoryURL = "([^"]+)";(.*?)\n\t\t\};', text, re.S):
            version = re.search(r'(?:minimumVersion|version) = "?([\w.+-]+)', body)
            dep(re.sub(r'\.git$', '', url.rstrip('/').rsplit('/', 1)[-1]), version[1] if version else '*')
        for v in sorted(set(re.findall(r'\bSWIFT_VERSION = ([\d.]+);', text))):
            ver('swift', v)
        unit['_xcode'] = rel
        return
    text = re.sub(r'(?m)^\s*//(?!\s*swift-tools).*$', '', scan.read(rel))
    if not text.strip():
        scan.warn('parse', rel, 'empty Package.swift')
    for v in re.findall(r'swift-tools-version:\s*([\d.]+)', text):
        ver('swift', v)
    for url, constraint in re.findall(r'''\.package\s*\(\s*(?:name:\s*"[^"]*"\s*,\s*)?url:\s*"([^"]+)"\s*,?\s*([^\n]*)''', text):
        version = re.search(r'"(\d[^"]*)"', constraint)
        dep(re.sub(r'\.git$', '', url.rstrip('/').rsplit('/', 1)[-1]), version[1] if version else '*')
    unit['_library'] = '.executableTarget' not in text and '.executable(' not in text


def parse_native(scan, report, unit, rel, dep):
    text = re.sub(r'(?m)#.*$', '', scan.read(rel))
    if rel.endswith('vcpkg.json'):
        dependencies = parse_data(scan, rel, 'json').get('dependencies')
        for item in dependencies if isinstance(dependencies, list) else []:
            if isinstance(item, dict):
                dep(item.get('name', ''), item.get('version>=', '*'))
            elif isinstance(item, str):
                dep(item.split('[')[0].replace('boost-', 'boost') if item == 'boost' else item, '*')
        return
    for lib, version in re.findall(r'(?i)(?:find_package|find_dependency|pkg_check_modules|dependency)\s*\(\s*["\']?([\w+.-]+)["\']?\s*([\d.]*)', text):
        dep(lib, version or '*')
    for lib, version in re.findall(r'''["']?\b(boost|asio|qt|grpc|openssl|libsodium|libcurl|sqlite3|libpq|drogon)/(\d[\w.]*)''', text, re.I):
        dep(lib, version)
    links = {'boost': r'-lboost_\w+|\bBoost::', 'openssl': r'-lssl\b|-lcrypto\b|\bOpenSSL::', 'libsodium': r'-lsodium\b|\blibsodium\b',
             'libcurl': r'-lcurl\b|\bCURL::|\blibcurl\b', 'grpc': r'-lgrpc|\bgRPC::', 'qt': r'\bQt[56]?::|qmake', 'asio': r'\basio(?:::asio|\.hpp|_standalone)\b',
             'sqlite3': r'-lsqlite3\b|\bSQLite::', 'libpq': r'-lpq\b|\bPostgreSQL::'}
    known = {n for _, n in unit['_deps']}
    aliases = {'libcurl': 'curl', 'libpq': 'postgresql', 'qt': 'qt6'}
    for lib, pattern in links.items():
        if re.search(pattern, text) and not {lib, aliases.get(lib, lib), 'qt5' if lib == 'qt' else lib} & known:
            dep(lib, '*')


def parse_manifest(scan, report, unit, rel, ecosystem):
    name = rel.rpartition('/')[2]
    manager = next(m['manager'] for m in unit['managers'] if m['ecosystem'] == ecosystem)
    dep = lambda n, v='*': add_dep(unit, ecosystem, n, v, rel)
    ver = lambda n, v: add_version(report, n, v, rel)
    cmd = lambda slot, c: add_command(report, unit['path'], slot, c, rel)
    if ecosystem == 'node':
        parse_node(scan, report, unit, rel, dep, ver, cmd, manager)
    elif ecosystem == 'rust':
        parse_cargo(scan, report, unit, rel, dep, ver)
    elif ecosystem == 'python':
        parse_python(scan, report, unit, rel, name, dep, ver, cmd, manager)
    elif ecosystem == 'php':
        obj = parse_data(scan, rel, 'json')
        for tbl in ('require', 'require-dev'):
            for n, v in table(obj, tbl).items():
                if n == 'php':
                    ver('php', v)
                else:
                    dep(n, v)
        unit['_scripts_php'] = set(table(obj, 'scripts'))
        for script in sorted(table(obj, 'scripts')):
            slot = command_slot(script)
            if slot:
                cmd(slot, 'composer run-script ' + quote(script))
        unit['_library'] = obj.get('type') in ('library', 'symfony-bundle', 'composer-plugin')
    elif ecosystem == 'go':
        text = scan.read(rel)
        if not text.strip():
            scan.warn('parse', rel, 'empty go.mod')
        module = re.search(r'^module\s+(\S+)', text, re.M)
        if module and catalog_row('go', module[1]):
            dep(module[1])
            unit['_dep_count'] -= 1
        for _, v in re.findall(r'^(go|toolchain)\s+(\S+)', text, re.M):
            ver('go', re.sub('^go', '', v))
        for n, v, tail in re.findall(r'^\s*(?:require\s+)?([\w.~/-]+\.[\w.~/-]+)\s+(v\d\S*)([^\n]*)', text, re.M):
            unit['_dep_count'] += 1
            if '// indirect' not in tail and '=>' not in tail:
                dep(n, v)
    elif ecosystem == 'ruby':
        text = scan.read(rel)
        for n, v in re.findall(r'''^\s*gem\s+["']([^"']+)["']\s*(?:,\s*["']([^"']*)["'])?''', text, re.M):
            dep(n, v or '*')
        for v in re.findall(r'''^\s*ruby\s+["']([^"']+)["']''', text, re.M):
            ver('ruby', v)
        unit['_library'] = bool(re.search(r'^\s*gemspec\b', text, re.M))
    elif ecosystem == 'java':
        parse_pom(scan, report, unit, rel, dep, ver)
    elif ecosystem == 'dotnet':
        parse_dotnet(scan, report, unit, rel, dep, ver)
    elif ecosystem == 'gradle':
        parse_gradle(scan, report, unit, rel, dep, ver, cmd, wrapper(scan, unit['path'], 'gradlew', 'gradle'))
    elif ecosystem == 'dart':
        parse_pubspec(scan, report, unit, rel, dep, ver)
    elif ecosystem == 'elixir':
        parse_mix(scan, report, unit, rel, dep, ver, cmd)
    elif ecosystem == 'swift':
        parse_swift(scan, report, unit, rel, dep, ver)
    else:
        parse_native(scan, report, unit, rel, dep)


def wrapper(scan, directory, script, fallback):
    """./gradlew, ../gradlew or the bare tool: the nearest wrapper up to the root."""
    for level, parent in enumerate(ancestors(directory)):
        if join_rel(parent, script) in scan.files:
            return ('../' * level or './') + script
    return fallback


RUNTIME_IMAGES = {'node': 'node', 'python': 'python', 'php': 'php', 'ruby': 'ruby', 'golang': 'go',
                  'eclipse-temurin': 'java', 'openjdk': 'java', 'amazoncorretto': 'java', 'elixir': 'elixir',
                  'dotnet/sdk': 'dotnet', 'dotnet/aspnet': 'dotnet', 'dotnet/runtime': 'dotnet', 'rust': 'rust',
                  'swift': 'swift', 'dart': 'dart', 'bun': 'bun', 'deno': 'deno', 'odoo': 'odoo'}
TOOL_NAMES = {'nodejs': 'node', 'golang': 'go', 'dotnet-core': 'dotnet', 'python3': 'python'}


def is_dockerfile(name):
    return bool(re.match(r'^(?:Dockerfile|Containerfile)(?:[.-].+)?$|^.+\.(?:dockerfile|Dockerfile)$', name)) and not name.endswith('.dockerignore')


def docker_images(text):
    """(image, tag, stage) for each external FROM, with ARG defaults applied."""
    args = dict(re.findall(r'''^\s*ARG\s+(\w+)=["']?([^\s"']+)''', text, re.M | re.I))
    stages, result = set(), []
    for image, stage in re.findall(r'^\s*FROM\s+(?:--\S+\s+)*(\S+)(?:\s+AS\s+(\S+))?', text, re.I | re.M):
        image = re.sub(r'\$\{?(\w+)(?::?-([^}]*))?\}?', lambda m: args.get(m[1], m[2] or m[0]), image).split('@')[0]
        base, sep, tag = image.rpartition(':')
        if image.lower() not in stages and image != 'scratch':
            result.append((base if sep and '/' not in tag else image, tag if sep and '/' not in tag else '', stage))
        if stage:
            stages.add(stage.lower())
    return result


def extract_versions(scan, report):
    singles = {'.nvmrc': 'node', '.node-version': 'node', '.python-version': 'python',
               '.ruby-version': 'ruby', 'rust-toolchain': 'rust'}
    for rel in sorted(scan.files):
        name = rel.rsplit('/', 1)[-1]
        if name in singles and not (name == 'rust-toolchain' and '[toolchain]' in scan.read(rel)):
            value = scan.read(rel).strip().splitlines()
            if value:
                add_version(report, singles[name], re.sub(r'^(?:ruby|python|node)-', '', value[0].split('#')[0].strip()), rel)
        elif name == '.tool-versions':
            for line in scan.read(rel).splitlines():
                parts = line.split('#')[0].split()
                if len(parts) > 1:
                    add_version(report, TOOL_NAMES.get(parts[0], parts[0]), ' '.join(parts[1:]), rel)
        elif name in ('mise.toml', '.mise.toml', 'rust-toolchain.toml', 'rust-toolchain'):
            obj = parse_data(scan, rel, 'toml')
            if name.startswith('rust-toolchain'):
                add_version(report, 'rust', table(obj, 'toolchain').get('channel'), rel)
                continue
            for key, value in sorted(table(obj, 'tools').items()):
                value = value.get('version') if isinstance(value, dict) else value
                value = value[0] if isinstance(value, list) and value else value
                add_version(report, TOOL_NAMES.get(key, key), value, rel)
        elif name == 'global.json':
            add_version(report, 'dotnet', table(parse_data(scan, rel, 'json'), 'sdk').get('version'), rel)
        elif name == '.fvmrc':
            add_version(report, 'flutter', parse_data(scan, rel, 'json').get('flutter'), rel)
        elif name == 'Directory.Build.props':
            doc = parse_xml(scan, rel)
            if doc is not None:
                dotnet_targets(doc, lambda n, v: add_version(report, n, v, rel))
        elif is_dockerfile(name) and is_product(rel):
            for image, tag, _ in docker_images(scan.read(rel)):
                short = image.rsplit('/', 1)[-1]
                runtime = RUNTIME_IMAGES.get(short) or RUNTIME_IMAGES.get('/'.join(image.split('/')[-2:]))
                if tag:
                    add_version(report, runtime or 'image ' + short, tag, rel)


# Container image names, connection-string schemes and provider names only.
DATA_NAMES = [
    (PG, r'postgres|postgis|timescale|pgvector|supabase|cockroach'), (MY, r'mysql|mariadb|percona'),
    (LITE, r'sqlite'), (MONGO, r'mongo'), (REDIS, r'redis|valkey'),
    (SEARCH, r'elasticsearch|opensearch'), (KAFKA, r'kafka|redpanda'), (RABBIT, r'rabbitmq|amqps?$'),
    (S3, r'minio|^s3$'), (MSSQL, r'mssql|sqlserver'),
]


def data_labels(name):
    return {label for label, pattern in DATA_NAMES if re.search(pattern, name, re.I)}


AUTH_WORDS = set('''auth authentication authenticator authorization authz authn login logins signin
 signup session sessions password passwords oauth oauth2 jwt sso passkey passkeys'''.split())
MONEY_WORDS = set('''payment payments transfer transfers wallet wallets order orders booking bookings
 inventory stock stocks ledger ledgers invoice invoices checkout refund refunds payout payouts'''.split())
LLM_WORDS = {'llm', 'openai', 'anthropic', 'ollama', 'langchain'}
UPLOAD_WORDS = {'upload', 'uploads', 'uploader'}
TEMPLATES = ('.html', '.htm', '.jsx', '.tsx', '.vue', '.svelte', '.astro', '.razor', '.cshtml', '.erb', '.blade.php',
             '.twig', '.heex', '.leex', '.jsp', '.ejs', '.pug', '.hbs', '.njk', '.jinja', '.jinja2', '.phtml')

# What standard libraries and framework calls reveal when no dependency names it.
_JS = [('http-api', r'\bhttps?(?:[\x27"]\))?\.createServer\(|\bcreateServer\(\s*(?:async\s*)?\(?\s*(?:req|request)\b|\bDeno\.serve\(|\bBun\.serve\('),
       ('outbound-http', r'''\bfetch\(\s*(?:[`'"]https?:|new URL|\w*(?:url|endpoint)\b)|\bhttps\.(?:get|request)\('''),
       ('websocket', r'\bnew WebSocket(?:Server)?\('), ('database', r'node:sqlite|bun:sqlite')]
_JVM = [('http-api', r'@(?:RestController|Controller|Path|WebServlet)\b'), ('file-upload', r'\bMultipartFile\b'),
        ('outbound-http', r'\b(?:RestTemplate|RestClient|WebClient|HttpClient|OkHttpClient|HttpURLConnection)\b|@FeignClient'),
        ('database', r'@Entity\b|\bJdbcTemplate\b|\bDriverManager\.getConnection'), ('background-jobs', r'@Scheduled\b')]
CODE_SIGNALS = {
    'JavaScript': _JS, 'TypeScript': _JS, 'Vue': _JS[1:3], 'Svelte': _JS[1:3], 'Java': _JVM, 'Kotlin': _JVM,
    'Go': [('http-api', r'\bhttp\.(?:HandleFunc|Handle|ListenAndServe|NewServeMux|Server\{)'),
           ('outbound-http', r'\bhttp\.(?:Get|Post|NewRequest(?:WithContext)?|DefaultClient|Client\{)'),
           ('file-upload', r'\.(?:FormFile|MultipartReader|ParseMultipartForm)\('), ('database', r'"database/sql"')],
    'Python': [('http-api', r'^\s*(?:from|import)\s+(?:http\.server|wsgiref|socketserver)\b'),
               ('outbound-http', r'^\s*(?:from|import)\s+(?:requests|httpx|urllib\.request|urllib3)\b|\burlopen\('),
               ('database', r'^\s*(?:from|import)\s+(?:sqlite3|psycopg2?|pymysql|MySQLdb|pymongo)\b'),
               ('file-upload', r'\bUploadFile\b|\brequest\.(?:FILES|files)\b')],
    'PHP': [('http-api', r'\$_(?:GET|POST|REQUEST)\b'), ('file-upload', r'\$_FILES\b|->file\('),
            ('outbound-http', r'\bcurl_init\(|\bHttp::(?:get|post|with)|new Client\('),
            ('database', r'\bnew PDO\(|\bmysqli\b|\bDB::(?:table|select|raw)')],
    'Ruby': [('outbound-http', r'\bNet::HTTP\b|\bURI\.open\b|\bOpenURI\b'), ('file-upload', r'\bhas_(?:one|many)_attached\b')],
    'C#': [('http-api', r'\[ApiController\]|\.Map(?:Get|Post|Put|Delete|Controllers)\('), ('file-upload', r'\bIFormFile\b'),
           ('outbound-http', r'\b(?:HttpClient|IHttpClientFactory|WebClient)\b'), ('database', r'\bDbContext\b|\bSqlConnection\b')],
    'Swift': [('outbound-http', r'\bURLSession\b'), ('mobile-ui', r'^\s*import\s+(?:SwiftUI|UIKit)\b')],
    'Dart': [('outbound-http', r'\bHttpClient\(')],
    'Rust': [('file-upload', r'\bMultipart\b')],
    'C': [('outbound-http', r'\bcurl_easy_')], 'C++': [('outbound-http', r'\bcurl_easy_')],
}
CODE_SIGNALS = {lang: [(s, re.compile(p, re.M | (0 if lang in ('Swift', 'Java', 'Kotlin') else re.I if lang in ('JavaScript', 'TypeScript') and s == 'outbound-http' else 0)))
                       for s, p in rows] for lang, rows in CODE_SIGNALS.items()}
CODE_DATA = [(LITE, re.compile(r'node:sqlite|bun:sqlite|^\s*(?:from|import)\s+sqlite3\b|django\.db\.backends\.sqlite3', re.M)),
             (PG, re.compile(r'django\.db\.backends\.postgresql')), (MY, re.compile(r'django\.db\.backends\.mysql'))]
LLM_HOSTS = re.compile(r'api\.(?:openai|anthropic)\.com|generativelanguage\.googleapis\.com')
CORE_WORDS = set('''server app main index route routes router handler handlers controller controllers api client
 http upload uploads db database service services settings socket program'''.split())


@functools.lru_cache(maxsize=131072)
def ext(rel):
    return os.path.splitext(rel)[1]


def sample_code(scan, report, hit):
    """Read a bounded, prioritized sample of product source for standard-library use."""
    candidates = [f for f in scan.files if EXTENSIONS.get(ext(f)) in CODE_SIGNALS and is_product(f)]
    candidates.sort(key=lambda f: (not CORE_WORDS & words(os.path.splitext(f.rpartition('/')[2])[0]), f.count('/'), f))
    if len(candidates) > SAMPLE_FILES:
        scan.limit('surfaces: %d of %d source files sampled' % (SAMPLE_FILES, len(candidates)))
    for rel in candidates[:SAMPLE_FILES]:
        lang, text = EXTENSIONS[ext(rel)], scan.head(rel, SAMPLE_BYTES)
        for surface, pattern in CODE_SIGNALS[lang]:
            if pattern.search(text):
                hit(surface, 1)
        for label, pattern in CODE_DATA:
            if pattern.search(text):
                report['_data'].add(label)
        if LLM_HOSTS.search(text):
            hit('llm', 2)
        if lang == 'Swift':
            for framework in sorted(set(re.findall(r'^\s*import\s+(SwiftUI|UIKit)\b', text, re.M))):
                unit = owner_unit(report, rel)
                if unit and ('swift', framework.lower()) not in unit['_deps']:
                    add_dep(unit, 'swift', framework, '(import)', rel)


def owner_unit(report, rel):
    for parent in ancestors(rel.rpartition('/')[0]):
        if (parent or '.') in report['_by_dir']:
            return report['_by_dir'][parent or '.']
    return None


def docker_user(scan, rel, text):
    """S19 when the final stage is known to run as root or does not say."""
    users, user, image = {}, '', ''
    for line in text.splitlines():
        stage = re.match(r'\s*FROM\s+(?:--\S+\s+)*(\S+)(?:\s+AS\s+(\S+))?', line, re.I)
        if stage:
            image, name = stage[1].split('@')[0], (stage[2] or '').lower()
            user = users.get(image.lower(), '')
            users[name or image] = user
        configured = re.match(r'\s*USER\s+(\S+)', line, re.I)
        if configured and image:
            user = configured[1]
            users[name or image] = user
    if not image:
        scan.warn('parse', rel, 'Dockerfile has no FROM instruction')
    elif not user and not re.search(r'nonroot|unprivileged|rootless', image):
        if re.search(r'^\s*USER\s', text, re.M | re.I):
            scan.warn('S19', rel, 'final Docker stage has no USER instruction (runs as the user of %s)' % redact(image))
        else:
            scan.warn('S19', rel, 'Dockerfile has no USER instruction (runs as the user of %s, usually root)' % redact(image))
    elif user.split(':')[0] in ('root', '0'):
        scan.warn('S19', rel, 'final Docker stage explicitly runs as root')


def evidence(scan, report):
    scores, data, infra = collections.Counter(), report['_data'], set()

    def hit(surface, weight):
        scores[surface] = min(scores[surface] + weight, 12)

    units = [u for u in report['units'] if not u['_example']] or report['units']
    for unit in units:
        data.update(unit['_data'])
        surfaces = {}
        for (eco, name), row in unit['_deps'].items():
            if row:
                for surface in row[1]:
                    surfaces.setdefault(surface, name)
                if row[2]:
                    data.add(row[2])
        if 'mobile-ui' in surfaces and surfaces.get('browser-ui') in ('react', 'vue', '@angular/core'):
            del surfaces['browser-ui']  # React Native and Ionic render an app, not a site.
        if 'browser-ui' in surfaces and 'http-api' not in surfaces and surfaces.get('outbound-http') in ('axios', 'ky', 'superagent'):
            del surfaces['outbound-http']  # A browser client calling its own API is not SSRF surface.
        for surface in surfaces:
            hit(surface, 3)
    flutter = [u['path'] for u in report['units'] if ('dart', 'flutter') in u['_deps']]
    for rel in sorted(scan.files):
        folder, _, name = rel.rpartition('/')
        stem, extension = os.path.splitext(name)
        product = is_product(rel)
        if is_dockerfile(name):
            infra.add('Dockerfile')
            hit('docker', 2)
            if product and '.devcontainer' not in rel:
                docker_user(scan, rel, scan.read(rel))
        elif extension in ('.yml', '.yaml') and name not in LOCK_NAMES and name != 'pubspec.yaml':
            if re.match(r'^(?:docker-)?compose(?:[.-].*)?\.ya?ml$', name):
                infra.add('docker-compose')
                hit('docker', 2)
                for image in re.findall(r'^\s*image:\s*["\']?([^\s"\']+)', scan.read(rel), re.M):
                    data.update(data_labels(image.rsplit('/', 1)[-1].split(':')[0]))
            elif re.match(r'^(?:application|bootstrap)(?:-.*)?\.ya?ml$', name) and product:
                for scheme in re.findall(r'\bjdbc:(\w+)|\b(mongodb|redis|amqp)(?:\+srv)?://', scan.read(rel)):
                    data.update(data_labels(''.join(scheme)))
            elif name == 'database.yml' and 'config' in folder.split('/'):
                for adapter in re.findall(r'^\s*adapter:\s*(\w+)', scan.read(rel), re.M):
                    data.update(data_labels(adapter))
            elif re.search(r'^kind:\s*(Deployment|Service|StatefulSet|DaemonSet|Pod|Job|CronJob|Ingress|ConfigMap|Kustomization)\b', scan.head(rel), re.M):
                infra.add('Kubernetes')
                hit('infrastructure-as-code', 2)
            if name == 'Chart.yaml':
                infra.add('Helm')
                hit('infrastructure-as-code', 2)
        if extension == '.properties' and name.startswith('application'):
            for scheme in re.findall(r'\bjdbc:(\w+)|\b(mongodb|redis|amqp)(?:\+srv)?://', scan.read(rel)):
                data.update(data_labels(''.join(scheme)))
        if extension == '.tf':
            infra.add('Terraform')
            hit('infrastructure-as-code', 2)
        if name in ('serverless.yml', 'serverless.yaml', 'serverless.ts', 'serverless.js', 'samconfig.toml',
                    'wrangler.toml', 'wrangler.jsonc', 'vercel.json', 'netlify.toml', 'fly.toml'):
            if name.startswith('serverless') and re.search(r'^\s*-?\s*(?:http|httpApi):', scan.read(rel), re.M):
                hit('http-api', 3)
            infra.add('serverless configuration' if name.startswith(('serverless', 'samconfig', 'wrangler')) else name)
            hit('infrastructure-as-code', 1)
        if '.github/workflows/' in rel and extension in ('.yml', '.yaml'):
            infra.add('GitHub Actions')
            hit('ci', 2)
        elif name == '.gitlab-ci.yml':
            infra.add('GitLab CI')
            hit('ci', 2)
        elif '.circleci/' in rel:
            infra.add('CircleCI')
            hit('ci', 2)
        elif name == 'Jenkinsfile':
            infra.add('Jenkins')
            hit('ci', 2)
        if extension == '.prisma':
            hit('database', 2)
            text = scan.read(rel)
            for model in re.findall(r'^\s*model\s+(\w+)', text, re.M):
                if MONEY_WORDS & words(model):
                    hit('money-or-stock', 1)
            for provider in re.findall(r'provider\s*=\s*"([^"]+)"', text):
                data.update(data_labels(provider))
        if 'env' in name and re.match(r'^(?:\.env\.(?:.+\.)?(?:example|sample|template|dist)|env\.example|example\.env)$', name):
            # Only schemes and the driver name are examined. Values are never kept or printed.
            text = scan.read(rel)
            for scheme in re.findall(r'\b([a-z][a-z0-9+.-]*)://', text, re.I):
                data.update(data_labels(scheme.split('+')[0]))
            for driver in re.findall(r'''^\s*DB_CONNECTION=["']?(\w+)''', text, re.M):
                data.update(data_labels({'pgsql': 'postgres'}.get(driver, driver)))
        if rel.endswith('config/database.php'):
            for driver in re.findall(r"'default'\s*=>\s*(?:env\([^,]+,\s*)?'(\w+)'", scan.read(rel))[:1]:
                data.update(data_labels({'pgsql': 'postgres'}.get(driver, driver)))
        if name == 'wp-config.php' or 'wp-content' in rel.split('/'):
            report['_markers'].setdefault('WordPress', rel)
        if name in ('odoo-bin', '__manifest__.py'):
            report['_markers'].setdefault('Odoo', rel)
        if name in ('sqlc.yaml', 'sqlc.yml', 'sqlc.json'):
            report['_markers'].setdefault('sqlc', rel)
        if not product:
            continue
        if extension in ('.graphql', '.gql', '.graphqls'):
            hit('graphql', 1)
        elif extension == '.proto':
            hit('grpc', 1)
        elif extension == '.sql':
            hit('database', 1)
        if name.endswith(TEMPLATES) and not any(rel.startswith(join_rel(f, 'web/')) for f in flutter):
            hit('browser-ui', 1)
        if extension in EXTENSIONS or extension == '.prisma':
            found = words(stem) | dir_words(folder)
            if AUTH_WORDS & found:
                hit('auth', 1)
            if MONEY_WORDS & found and not (found & {'sort', 'by'} and MONEY_WORDS & found <= {'order', 'orders'}):
                hit('money-or-stock', 1)
            if LLM_WORDS & found:
                hit('llm', 1)
            if UPLOAD_WORDS & found:
                hit('file-upload', 1)
        # "product" and "reproduce" are not "prod".
        if extension in ('.py', '.json', '.yaml', '.yml', '.toml', '.ini', '.cfg', '.properties', '.exs', '.php', '.rb') and \
                re.search(r'(?:^|[/_.-])(?:prod|production|release)(?:[/_.\s-]|$)', rel.lower()) and '.github/' not in rel:
            if re.search(r'''(?im)^[\s"'-]*(?:\w+[._])?debug(?:[._-]enabled)?["']?\s*(?:=>|[=:])\s*["']?(?:true|1|on)\b''', scan.read(rel)):
                scan.warn('S19', rel, 'debug enabled in production-looking configuration')
    if any(d.rsplit('/', 1)[-1] == 'wp-content' for d in scan.dirs):
        report['_markers'].setdefault('WordPress', next(d for d in sorted(scan.dirs) if d.rsplit('/', 1)[-1] == 'wp-content'))
    for marker, surfaces in (('WordPress', ('http-api', 'browser-ui', 'database')), ('Odoo', ('http-api', 'browser-ui', 'database')), ('sqlc', ('database',))):
        if marker in report['_markers']:
            for surface in surfaces:
                hit(surface, 3)
            data.update({'WordPress': {MY}, 'Odoo': {PG}}.get(marker, set()))
    sample_code(scan, report, hit)
    if data - {S3, KAFKA, RABBIT, REDIS}:
        hit('database', 2)
    if REDIS in data:
        hit('cache', 1)
    report['data'] = sorted(data)
    report['infrastructure'] = sorted(infra)
    report['_scores'] = scores
    report['surfaces'] = [s for s in SURFACE_ORDER if scores[s]]


LAYER_ENTRY = ('routes', 'routers', 'router', 'handlers', 'handler', 'controllers', 'controller', 'endpoints', 'resources', 'rest')
LAYER_LOGIC = ('services', 'service', 'usecases')
LAYER_DATA = ('repositories', 'repository', 'repos', 'repo', 'dao', 'dal', 'store', 'models', 'model')


def shape_of(names):
    """(label, directories) for the subdirectories of one directory, or None."""
    pick = lambda options: next((n for n in options if n in names), None)
    if all(n in names for n in ('controllers', 'models', 'views')):
        return 'MVC', ['controllers', 'models', 'views']
    if 'ports' in names and 'adapters' in names:
        return 'Clean / Hexagonal', ['ports', 'adapters']
    outer = pick(('infrastructure', 'infra', 'adapters'))
    inner = pick(('application', 'usecases', 'use_cases', 'usecase', 'use-cases'))
    if 'domain' in names and inner and outer:
        return 'Clean / Hexagonal', ['domain', inner, outer]
    if 'entities' in names and inner:
        return 'Clean / Hexagonal', [inner, 'entities']
    entry, logic, store = pick(LAYER_ENTRY), pick(LAYER_LOGIC), pick(LAYER_DATA)
    if entry and logic and store:
        return 'layered', [entry, logic, store]
    return None


def architecture(scan, report):
    hints = []
    dirs = sorted(d for d in scan.dirs if not any(p in NON_PRODUCT for p in d.lower().split('/')))
    children = collections.defaultdict(dict)
    for d in dirs:
        parent, _, name = d.rpartition('/')
        children[parent][name.lower()] = name
    names = {f.rpartition('/')[2]: f for f in sorted(scan.files, reverse=True) if f.count('/') < 3}
    grouped = collections.Counter(u['path'].partition('/')[0] for u in report['units'] if '/' in u['path'])
    evidence_for = [d + '/*' for d in ('apps', 'packages', 'services', 'libs') if grouped[d]]
    evidence_for = evidence_for if sum(grouped[d[:-2]] for d in evidence_for) >= 2 else []
    evidence_for += [n for n in ('turbo.json', 'nx.json', 'lerna.json') if n in names]
    if 'pnpm-workspace.yaml' in names and re.search(r'^packages:', scan.read(names['pnpm-workspace.yaml']), re.M):
        evidence_for.append('pnpm-workspace.yaml')
    evidence_for += ['workspaces in ' + join_rel(u['path'], 'package.json') for u in report['units'] if 'node' in u['_workspace']][:1]
    if evidence_for:
        hints.append('monorepo (%s)' % ', '.join(evidence_for))
    service_dirs = []
    for rel in scan.files:
        folder, _, name = rel.rpartition('/')
        unit = report['_by_dir'].get(folder)
        if folder and is_dockerfile(name) and is_product(rel) and unit and (unit['_api'] or 'services' in folder.split('/')[:-1]):
            service_dirs.append(folder + '/Dockerfile')
    if len(set(service_dirs)) > 1:
        hints.append('microservices (%s)' % some(sorted(set(service_dirs)), 4))
    # Each hint names sibling directories: folders of unrelated modules are never combined.
    shapes = collections.OrderedDict()
    for parent in sorted(children, key=lambda p: (p.count('/') if p else -1, p)):
        shape = shape_of(children[parent])
        if shape:
            shapes.setdefault(shape[0], []).append((parent, [children[parent][n] + '/' for n in shape[1]]))
        for folder in ('features', 'modules', 'slices'):
            base = join_rel(parent, children[parent][folder]) if folder in children[parent] else None
            if not base:
                continue
            shaped = [f for f in sorted(children[base].values()) if has_slice(scan, base + '/' + f)]
            if len(shaped) >= 2:
                hints.append('%s looks like %s (%s)' % (base + '/*', 'a modular monolith with vertical slices' if folder == 'modules'
                                                        else 'vertical slices', some([f + '/' for f in shaped], 4)))
    for label, places in shapes.items():
        parent, folders = places[0]
        hints.append('%s looks %s (%s)%s' % (parent or 'root', label if label == 'layered' else 'like ' + label, ', '.join(folders),
                                                 ' and %d more places' % (len(places) - 1) if len(places) > 1 else ''))
    for unit in report['units']:
        base = unit['path']
        label = 'root' if base == '.' else base
        deps = {name for _, name in unit['_deps']}
        below = lambda path: join_rel(base, path) in scan.dirs
        for marker, places in (('laravel/framework', ('app/Http/Controllers', 'app/Models', 'resources/views')),
                               ('rails', ('app/controllers', 'app/models', 'app/views'))):
            if marker in deps and below(places[0]) and not any(h.startswith(join_rel(base, 'app') + ' looks like MVC') for h in hints):
                hints.append('%s looks like MVC (%s)' % (label, ', '.join(p + '/' for p in places if below(p))))
        if 'phoenix' in deps:
            controllers = [d for d in dirs if d.startswith(join_rel(base, 'lib/')) and d.endswith('/controllers')]
            contexts = [d for d in dirs if d.startswith(join_rel(base, 'lib/')) and d + '.ex' in scan.files and not d.endswith('_web')]
            if controllers:
                hints.append('%s looks like Phoenix MVC (%s/)' % (label, controllers[0]))
            if len(contexts) >= 2:
                hints.append('%s has Phoenix contexts (%s)' % (label, some([c + '/' for c in contexts], 4)))
        if unit['_workspace'] - {'node', 'dart'}:
            members = sum(1 for u in report['units'] if u is not unit and u['_root'] is unit)
            kinds = {'rust': 'Cargo workspace', 'java': 'multi-module Maven build', 'gradle': 'multi-project Gradle build',
                     'dotnet': '.NET solution', 'elixir': 'Mix umbrella project'}
            if members:
                hints.append('%s is a %s (%s)' % (label, ' and '.join(kinds[k] for k in sorted(unit['_workspace'] & set(kinds))), plural(members, 'member')))
        if below('packs') or any('modulith' in d for d in deps):
            hints.append('%s looks like a modular monolith (%s)' % (label, 'packs/' if below('packs') else 'Spring Modulith'))
    django = sorted({f.rpartition('/')[0] for f in scan.files if is_product(f) and '/' in f and
                     f.endswith('/models.py') and re.sub(r'models\.py$', 'views.py', f) in scan.files})
    if django and 'Odoo' not in report['_markers']:
        hints.append('Django apps with models.py and views.py (%s)' % some([d + '/' for d in django], 4))
    addons = collections.Counter(f.rpartition('/')[0].rpartition('/')[0] or '.' for f in scan.files if f.endswith('/__manifest__.py'))
    if addons:
        hints.append('Odoo add-ons (%s)' % some(['%s: %d' % (d, n) for d, n in sorted(addons.items(), key=lambda p: (-p[1], p[0]))], 4))
    report['architecture_hints'] = list(dict.fromkeys(hints))


def has_slice(scan, prefix):
    entry = data = False
    for rel in scan.files_below(prefix):
        found = words(os.path.splitext(rel.rpartition('/')[2])[0]) | words(rel.rpartition('/')[0].rpartition('/')[2])
        entry = entry or bool(found & {'handler', 'handlers', 'controller', 'controllers', 'route', 'routes', 'router', 'endpoint', 'endpoints', 'page', 'screen'})
        data = data or bool(found & {'model', 'models', 'repository', 'repositories', 'repo', 'data', 'entity', 'entities', 'store', 'schema', 'service', 'dao'})
    return entry and data


def files_below(self, prefix):
    if not hasattr(self, '_index'):
        self._index = collections.defaultdict(list)
        for rel in self.files:
            for parent in ancestors(rel.rpartition('/')[0]):
                self._index[parent].append(rel)
    return self._index.get(prefix, [])


Scanner.files_below = files_below


def task_targets(text, tool):
    """Target names of a Makefile or justfile. "NAME ?= http://..." is an assignment."""
    names = []
    for line in text.splitlines():
        left, colon, right = line.partition(':')
        if not colon or not re.match(r'^@?[A-Za-z_]', line) or right.startswith('='):
            continue
        if tool == 'make':
            if '=' not in left and not right.startswith(':='):
                names += [n for n in left.split() if re.match(r'^[\w./-]+$', n)]
        elif left.split()[0] not in ('alias', 'set', 'export', 'import', 'mod'):
            names.append(left.split()[0].lstrip('@'))
    return list(dict.fromkeys(names))


def project_commands(scan, report, unit):
    base = unit['path']
    here = lambda name: join_rel(base, name) if join_rel(base, name) in scan.files else None
    deps = {name for _, name in unit['_deps']}
    define = lambda slot, command, source: add_command(report, base, slot, command, source)
    for filename, prefix in [('Makefile', 'make'), ('GNUmakefile', 'make'), ('justfile', 'just'), ('Justfile', 'just'), ('.justfile', 'just')]:
        rel = here(filename)
        if rel:
            targets = task_targets(scan.read(rel), prefix)
            for target in targets:
                slot = command_slot(target)
                if slot:
                    define(slot, prefix + ' ' + quote(target), rel)
    for filename in ('Taskfile.yml', 'Taskfile.yaml'):
        rel = here(filename)
        if rel:
            block = re.search(r'^tasks:\s*\n((?:[ \t]+.*\n?|\s*\n)*)', scan.read(rel), re.M)
            for task in re.findall(r'^  ([\w:.-]+):\s*(?:\S.*)?$', block[1] if block else '', re.M):
                slot = command_slot(task)
                if slot:
                    define(slot, 'task ' + quote(task), rel)
    if here('Rakefile'):
        text = scan.read(here('Rakefile'))
        tasks = [next(p for p in parts if p) for parts in re.findall(r'''^\s*task\s*\(?\s*(?::(\w+)|["']([^"']+)["']|(\w+):)''', text, re.M)]
        tasks += re.findall(r'''(?:Rake::TestTask|RSpec::Core::RakeTask)\.new\s*\(?\s*:(\w+)''', text)
        for target in sorted(set(tasks)):
            slot = command_slot(target)
            if slot:
                define(slot, 'bundle exec rake ' + quote(target), here('Rakefile'))
    if 'rails' in deps and here('bin/rails'):
        define('run / dev', here('bin/dev') and 'bin/dev' or 'bin/rails server', here('bin/dev') or here('bin/rails'))
        if 'rspec-rails' not in deps and join_rel(base, 'test') in scan.dirs:
            define('test', 'bin/rails test', here('bin/rails'))
    if ('rspec' in deps or 'rspec-rails' in deps) and (here('.rspec') or join_rel(base, 'spec') in scan.dirs):
        define('test', 'bundle exec rspec', here('.rspec') or join_rel(base, 'spec'))
    if here('.rubocop.yml'):
        define('lint', 'bundle exec rubocop', here('.rubocop.yml'))
    if here('artisan') and 'laravel/lumen-framework' not in deps:
        define('run / dev', 'php artisan serve', here('artisan'))
    phpunit = here('phpunit.xml') or here('phpunit.xml.dist')
    if ('php', 'phpunit/phpunit') in unit['_deps'] or phpunit or ('php', 'pestphp/pest') in unit['_deps']:
        source = phpunit or join_rel(base, 'composer.json')
        define('test', 'vendor/bin/pest' if 'pestphp/pest' in deps else 'vendor/bin/phpunit', source)
    for name in ('phpstan.neon', 'phpstan.neon.dist'):
        if here(name):
            define('lint', 'vendor/bin/phpstan analyse', here(name))
            break
    if here('manage.py') and 'python' in {m['ecosystem'] for m in unit['managers']}:
        define('run / dev', 'python3 manage.py runserver', here('manage.py'))
        if 'pytest' not in deps:
            define('test', 'python3 manage.py test', here('manage.py'))
    manager = {m['ecosystem']: m['manager'] for m in unit['managers']}
    if 'python' in manager:
        for filename, tool in PYTHON_TOOL_FILES.items():
            if here(filename):
                for key, slot, action in PYTHON_TOOLS:
                    if key == tool:
                        define(slot, python_prefix(manager['python']) + action, here(filename))
    # The build tool itself supplies these tasks; a workspace root covers its members.
    for eco, commands in builtin_commands(scan, unit):
        source = next(f for f in unit['manifests'] if manifest_kind(f)[0] == eco)
        for slot, command in commands:
            if (base, slot, eco) not in report['_ci_tools']:
                define(slot, command, source)
    for eco, slot, command in default_commands(scan, report, unit):
        if (base, slot) not in report.get('_defined_slots', set()) or (slot in ('install', 'audit') and len(unit['managers']) > 1
                                                                       and not (base, slot, eco) in report['_ci_tools']):
            add_command(report, base, slot, command, 'ecosystem convention', True)
            if slot == 'test' and {'pytest', 'vitest', 'jest'} & deps:
                report['_default_tests'].add((base, slot))


def builtin_commands(scan, unit):
    if unit['_root'] is not None:
        return
    for eco in [m['ecosystem'] for m in unit['managers']]:
        if eco == 'rust':
            flag = ' --workspace' if 'rust' in unit['_workspace'] else ''
            yield eco, [('build', 'cargo build' + flag), ('test', 'cargo test' + flag), ('lint', 'cargo clippy%s --all-targets' % flag),
                        ('typecheck', 'cargo check' + flag), ('format', 'cargo fmt --all --check')]
        elif eco == 'go':
            yield eco, [('build', 'go build ./...'), ('test', 'go test ./...'), ('lint', 'go vet ./...'), ('format', 'gofmt -l .')]
        elif eco == 'java':
            tool = wrapper(scan, unit['path'], 'mvnw', 'mvn')
            yield eco, [('build', tool + ' package'), ('test', tool + ' test')]
        elif eco == 'gradle' and (unit.get('_gradle_code') or 'gradle' in unit['_workspace']):
            tool = wrapper(scan, unit['path'], 'gradlew', 'gradle')
            yield eco, [('build', tool + ' build'), ('test', tool + ' test')]


def default_commands(scan, report, unit):
    """Ecosystem defaults, yielded as (ecosystem, slot, command)."""
    base, root = unit['path'], unit['_root'] is None
    deps = {name for _, name in unit['_deps']}
    here = lambda name: join_rel(base, name) in scan.files
    for item in unit['managers']:
        eco, manager, lock = item['ecosystem'], item['manager'], item['lockfile']
        owns_lock = not lock or unit_dir(lock) == base or base not in report['_by_dir'] or unit_dir(lock) not in report['_by_dir']
        rows = {}
        if eco == 'node':
            pin = package_manager(scan, base)[1]
            classic = manager == 'yarn' and (numeric(pin)[:1] == (1,) or bool(lock) and '# yarn lockfile v1' in scan.head(lock))
            if owns_lock:
                rows['install'] = {
                    'npm': 'npm ci' if lock else 'npm install', 'pnpm': 'pnpm install --frozen-lockfile' if lock else 'pnpm install',
                    'yarn': ('yarn install --frozen-lockfile' if classic else 'yarn install --immutable') if lock else 'yarn install',
                    'bun': 'bun install --frozen-lockfile' if lock else 'bun install'}[manager]
                if lock:
                    rows['audit'] = 'yarn npm audit' if manager == 'yarn' and not classic else manager + ' audit'
            runner = {'npm': 'npx --no-install ', 'pnpm': 'pnpm exec ', 'yarn': 'yarn ', 'bun': 'bunx --no-install '}[manager]
            if here('tsconfig.json'):
                rows['typecheck'] = runner + 'tsc --noEmit'
            if unit['_tests_own'] and ('vitest' in deps or 'jest' in deps):
                rows['test'] = runner + ('vitest run' if 'vitest' in deps else 'jest')
        elif eco == 'python':
            requirements = [f for f in unit['manifests'] if f.endswith('.txt')]
            chosen = next((f for f in requirements if f.endswith('/requirements.txt') or f == 'requirements.txt'), requirements[0] if requirements else None)
            local = chosen[len(base) + 1:] if chosen and base != '.' else chosen
            install = {'uv': 'uv sync --locked' if lock else 'uv sync', 'poetry': 'poetry install', 'pdm': 'pdm sync' if lock else 'pdm install',
                       'pipenv': 'pipenv sync' if lock else 'pipenv install'}.get(manager)
            if owns_lock:
                rows.update(install=install or ('python3 -m pip install -r ' + quote(local) if local else 'python3 -m pip install .'),
                            audit='pip-audit' + (' -r ' + quote(local) if local and not install else ''))
            if unit['_tests'] or 'pytest' in deps:
                rows['test'] = python_prefix(manager) + ('pytest' if 'pytest' in deps else 'unittest discover' if manager not in ('uv', 'poetry', 'pdm', 'pipenv')
                                                         else 'python -m unittest discover')
        elif eco == 'rust' and root:
            rows.update(install='cargo fetch' + (' --locked' if lock else ''), audit='cargo audit')
        elif eco == 'go':
            rows.update(install='go mod download', audit='govulncheck ./...')
        elif eco == 'php':
            rows.update(install='composer install', audit='composer audit')
        elif eco == 'ruby':
            rows.update(install='bundle install', audit='bundle exec bundle-audit check --update')
        elif eco == 'java' and root:
            rows.update(install=wrapper(scan, base, 'mvnw', 'mvn') + ' dependency:resolve')
        elif eco == 'gradle' and root:
            rows.update(install=wrapper(scan, base, 'gradlew', 'gradle') + ' dependencies')
        elif eco == 'dotnet' and root:
            rows.update(install='dotnet restore', build='dotnet build', test='dotnet test',
                        format='dotnet format --verify-no-changes', audit='dotnet list package --vulnerable --include-transitive')
        elif eco == 'swift' and '_xcode' in unit and not here('Package.swift'):
            rows.update(build='xcodebuild -project %s build' % quote(unit['_xcode'].rpartition('/')[2]))
        elif eco == 'swift':
            rows.update(install='swift package resolve', build='swift build', test='swift test')
        elif eco == 'dart':
            tool = 'flutter' if 'flutter' in deps or any(('dart', 'flutter') in u['_deps'] and u['_root'] is unit for u in report['units']) else 'dart'
            if owns_lock:
                rows['install'] = tool + ' pub get'
            if not ('dart' in unit['_workspace'] and not unit['_tests_own']):
                rows['test'] = tool + ' test'
            rows.update(lint=tool + ' analyze', format='dart format --output=none --set-exit-if-changed .')
            if 'flutter' in deps and here('lib/main.dart'):
                rows['run / dev'] = 'flutter run'
        elif eco == 'elixir' and root:
            rows.update(install='mix deps.get', build='mix compile --warnings-as-errors', test='mix test',
                        format='mix format --check-formatted', audit='mix hex.audit')
            if 'phoenix' in deps:
                rows['run / dev'] = 'mix phx.server'
        elif eco == 'cmake' and root:
            rows.update(build='cmake -S . -B build && cmake --build build', test='ctest --test-dir build')
        elif eco == 'meson' and root:
            rows.update(build='meson setup build && meson compile -C build', test='meson test -C build')
        elif eco == 'make' and 'all' in unit['_targets'].get('make', ()):
            rows.update(build='make all')
        for slot in SLOTS:
            if slot in rows:
                yield eco, slot, rows[slot]


def yaml_scalar(value):
    value = strip_comment(value).strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ('"', "'"):
        return value[1:-1].replace("''", "'") if value[0] == "'" else value[1:-1]
    return value


CI_DIRECT = {'pytest': 'test', 'rspec': 'test', 'ctest': 'test', 'vitest': 'test', 'jest': 'test', 'mocha': 'test', 'phpunit': 'test',
             'pest': 'test', 'tox': 'test', 'nox': 'test', 'mypy': 'typecheck', 'pyright': 'typecheck', 'tsc': 'typecheck', 'vue-tsc': 'typecheck',
             'eslint': 'lint', 'rubocop': 'lint', 'flake8': 'lint', 'phpstan': 'lint', 'golangci-lint': 'lint', 'staticcheck': 'lint',
             'shellcheck': 'lint', 'pylint': 'lint', 'ktlint': 'lint', 'swiftlint': 'lint', 'clang-tidy': 'lint', 'prettier': 'format', 'gofmt': 'format',
             'gofumpt': 'format', 'black': 'format', 'pint': 'format', 'clang-format': 'format', 'govulncheck': 'audit', 'pip-audit': 'audit',
             'bundler-audit': 'audit', 'bundle-audit': 'audit', 'brakeman': 'audit', 'bandit': 'audit', 'gosec': 'audit', 'trivy': 'audit'}
CI_TOOLS = {'npm': 'node', 'pnpm': 'node', 'yarn': 'node', 'bun': 'node', 'cargo': 'rust', 'go': 'go', 'gofmt': 'go', 'mvn': 'java', 'mvnw': 'java',
            'gradle': 'gradle', 'gradlew': 'gradle', 'mix': 'elixir', 'dotnet': 'dotnet', 'composer': 'php', 'bundle': 'ruby', 'flutter': 'dart',
            'dart': 'dart', 'uv': 'python', 'pip': 'python', 'pip3': 'python', 'poetry': 'python', 'pdm': 'python', 'pipenv': 'python',
            'swift': 'swift', 'make': None, 'just': None, 'task': None}
CI_VERBS = {'ci': 'install', 'sync': 'install', 'deps.get': 'install', 'restore': 'install', 'vet': 'lint', 'clippy': 'lint', 'credo': 'lint',
            'dialyzer': 'typecheck', 'check': 'typecheck', 'package': 'build', 'compile': 'build', 'assemble': 'build', 'verify': 'test',
            'nextest': 'test', 'deny': 'audit', 'hex.audit': 'audit', 'deps.audit': 'audit', 'analyze': 'lint', 'publish': 'build'}


def shell_segments(command):
    """Argument lists of the simple commands in one shell line."""
    try:
        lexer = shlex.shlex(command, posix=True, punctuation_chars=';&|\n')
        lexer.whitespace = ' \t\r'
        lexer.whitespace_split = True
        lexer.commenters = ''
        tokens = list(lexer)
    except ValueError:
        return []
    segments, segment = [], []
    for token in tokens + [';']:
        if not token or any(c not in ';&|\n' for c in token):
            segment.append(token)
            continue
        while segment and (re.match(r'^\w+=', segment[0]) or segment[0] in ('sudo', 'time', 'env', '!')):
            segment.pop(0)
        if segment:
            segments.append(segment)
        segment = []
    return segments


def classify(segment):
    """(slot, ecosystem) of one simple command, from its executable tokens only."""
    tool, args = segment[0].rsplit('/', 1)[-1], segment[1:]
    plain = [a for a in args if not a.startswith('-')]
    if tool in ('npx', 'bunx') and plain:
        return classify(plain)
    if tool in ('uv', 'poetry', 'pipenv', 'pdm') and plain[:1] == ['run'] and len(plain) > 1:
        return classify(plain[1:])[0], 'python'
    if tool in ('pnpm', 'yarn', 'bundle', 'npm') and plain[:1] in (['exec'], ['dlx']) and len(plain) > 1:
        return classify(plain[1:])[0], CI_TOOLS[tool]
    if tool in ('python', 'python3'):
        if '-m' in args and args.index('-m') + 1 < len(args):
            module = args[args.index('-m') + 1]
            if module == 'unittest':
                return 'test', 'python'
            return (classify([module] + args[args.index('-m') + 2:])[0], 'python') if module in CI_DIRECT or module in ('ruff', 'pip') else (None, None)
        return ('test', 'python') if plain[:2] == ['manage.py', 'test'] else (None, None)
    if tool == 'php' and plain[:2] == ['artisan', 'test'] or tool == 'rails' and plain[:1] == ['test']:
        return 'test', 'php' if tool == 'php' else 'ruby'
    if tool in CI_DIRECT:
        return CI_DIRECT[tool], {'gofmt': 'go', 'govulncheck': 'go', 'golangci-lint': 'go'}.get(tool)
    if tool == 'ruff':
        return ('format' if plain[:1] == ['format'] else 'lint'), 'python'
    if tool == 'biome':
        return {'format': 'format', 'check': 'lint', 'lint': 'lint', 'ci': 'lint'}.get((plain or [''])[0]), 'node'
    if tool == 'playwright':
        return ('test' if plain[:1] == ['test'] else None), 'node'
    if tool == 'xcodebuild':
        return ('test' if 'test' in plain else 'build' if 'build' in plain else None), 'swift'
    if tool not in CI_TOOLS:
        return None, None
    eco, verbs = CI_TOOLS[tool], [a for a in plain if a not in ('run', 'run-script')]
    if not verbs:
        return ('install' if tool == 'yarn' and not args else None), eco
    verb = verbs[0]
    if tool in ('pip', 'pip3') or (tool == 'uv' and verb == 'pip'):
        # "pip install ruff" adds a CI tool; only -r, -e or "." installs the project.
        return ('install' if 'install' in plain and (set(args) & {'-r', '-e', '--requirement', '--editable', '.'}) else None), eco
    if eco == 'node' and verb in ('install', 'i', 'add'):
        return ('install' if len(verbs) == 1 and not set(args) & {'-g', '--global'} and verb != 'add' else None), eco
    if tool in ('cargo', 'go') and verb == 'install' or tool in ('npm', 'pnpm', 'yarn') and verb == 'publish':
        return None, eco
    if verb == 'pub' or (tool == 'go' and verb == 'mod'):
        return ('install' if set(verbs[1:]) & {'get', 'download'} else None), eco
    if tool in ('mvn', 'mvnw', 'gradle', 'gradlew'):
        slots = [CI_VERBS.get(v.split(':')[-1]) or command_slot(v.split(':')[-1]) for v in verbs]
        slots = [s for s in slots if s]
        return ('test' if 'test' in slots else slots[-1] if slots else None), eco
    if eco == 'node' and 'run' not in plain and verb not in ('test', 'ci', 'audit', 'start') and tool == 'npm':
        return None, eco
    if tool in ('make', 'just', 'task', 'npm', 'pnpm', 'yarn', 'bun', 'composer') and verb != 'ci':
        return command_slot(verb), eco
    return CI_VERBS.get(verb) or command_slot(verb), eco


def ci_slots(command):
    """Classify executable tokens, never words inside echo/comments/arguments."""
    return {slot for slot, _ in (classify(s) for s in shell_segments(command)) if slot}


def logical_lines(text):
    """Shell lines with continuations joined and here-documents removed."""
    lines, current, heredoc = [], '', None
    for line in text.split('\n'):
        if heredoc:
            heredoc = None if line.strip() == heredoc else heredoc
            continue
        stripped = line.strip()
        if not current and (not stripped or stripped.startswith('#')):
            continue
        if stripped.endswith('\\'):
            current += stripped[:-1].rstrip() + ' '
            continue
        lines.append(current + stripped)
        current = ''
        match = re.search(r'''<<-?\s*["']?(\w+)''', stripped)
        heredoc = match[1] if match else None
    return lines + ([current.strip()] if current.strip() else [])


def missing_script(unit, segment):
    """True when a CI line calls a script or target the project does not define."""
    tool, args = segment[0].rsplit('/', 1)[-1], segment[1:]
    if unit is None or any(a.startswith(('-w', '--w', '-C', '--prefix', '--filter', '-F', '-r', '--cwd', '-f', '--dir')) for a in args):
        return False
    plain = [a for a in args if not a.startswith('-')]
    if tool in ('npm', 'pnpm', 'yarn', 'bun') and unit.get('_scripts') is not None:
        if plain[:1] == ['run'] and len(plain) > 1:
            return plain[1] not in unit['_scripts']
        return tool == 'npm' and plain[:1] == ['test'] and 'test' not in unit['_scripts']
    if tool in ('make', 'just') and unit['_targets'].get(tool) and plain and '=' not in plain[0]:
        return plain[0] not in unit['_targets'][tool]
    return False


def ci_runs(raw, github):
    """Yield (working directory, shell text) for the literal commands of one workflow file."""
    stack, contexts, defaults = [], [], {}
    block_until = None
    for line in raw:
        indent = len(line) - len(line.lstrip())
        if block_until is not None and line.strip() and indent <= block_until:
            block_until = None
        if not line.strip() or line.lstrip().startswith('#') or block_until is not None:
            contexts.append(None)
            continue
        while stack and stack[-1][0] >= indent:
            stack.pop()
        context = tuple(k for _, k in stack)
        contexts.append(context)
        match = re.match(r'\s*(?:-\s+)?([\w.-]+):(?:\s+(.*))?$', line)
        if not match:
            continue
        key, value = match[1], strip_comment(match[2] or '').strip()
        if key == 'working-directory' and 'defaults' in context:
            defaults[context[:context.index('defaults')]] = yaml_scalar(value)
        if re.match(r'^[|>][+-]?\d*$', value):
            block_until = indent
        elif not value:
            stack.append((indent, key))
    for index, line in enumerate(raw):
        match = re.match(r'(\s*(?:-\s+)?)(run|command|script|before_script):(?:\s+(.*))?$', line)
        if not match or contexts[index] is None or 'defaults' in contexts[index]:
            continue
        indent, key = len(match[1]), match[2]
        value, workdir = strip_comment(match[3] or '').strip(), '.'
        for scope, directory in sorted(defaults.items(), key=lambda item: len(item[0])):
            if contexts[index][:len(scope)] == scope:
                workdir = directory
        # Step siblings may stand before or after "run"; they share its column.
        for direction in ((range(index, -1, -1), range(index + 1, len(raw))) if github else ()):
            for position in direction:
                other = raw[position]
                if contexts[position] is None:
                    continue
                column = len(re.match(r'\s*(?:-\s+)?', other)[0])
                if column < indent or (position > index and re.match(r'\s*-\s', other) and column <= indent):
                    break
                found = re.match(r'\s*(?:-\s+)?working-directory:\s*(.*)', other)
                if found and column == indent:
                    workdir = yaml_scalar(found[1])
                if position <= index and re.match(r'\s*-\s', other) and column == indent:
                    break
        block = []
        for following in raw[index + 1:]:
            spaces = len(following) - len(following.lstrip())
            is_item = not value and re.match(r'\s*-\s', following) and spaces >= len(line) - len(line.lstrip())
            if following.strip() and spaces <= len(line) - len(line.lstrip()) and not is_item:
                break
            block.append(following)
        if value and value[0] not in '|>':
            if not value.startswith('['):
                yield workdir, yaml_scalar(value)
        elif value.startswith('>'):
            yield workdir, ' '.join(b.strip() for b in block if b.strip())
        elif value:
            yield workdir, '\n'.join(block)
        elif key in ('script', 'before_script'):
            items = []
            for text in block:
                if re.match(r'\s*-\s', text):
                    items.append(yaml_scalar(text.strip()[2:]))
            yield workdir, '\n'.join(i for i in items if i not in ('|', '>', '|-', '>-'))


def ci_commands(scan, report):
    """Commands the CI files really run, attributed to the unit they run in."""
    omitted = 0
    for rel in sorted(scan.files):
        github = '.github/workflows/' in rel
        if not ((github or '.circleci/' in rel) and rel.endswith(('.yml', '.yaml')) or rel.rsplit('/', 1)[-1] == '.gitlab-ci.yml'):
            continue
        # A nested repository's CI runs in that repository, not in the scan root.
        home = re.split(r'(?:^|/)(?:\.github|\.circleci|\.gitlab-ci\.yml)(?:/|$)', rel)[0]
        for workdir, text in ci_runs(scan.read(rel).splitlines(), github):
            workdir = os.path.normpath(os.path.join(home, workdir or '.')).replace(os.sep, '/')
            cwd = workdir
            for line in logical_lines(text):
                segments = shell_segments(line)
                if len(segments) == 1 and segments[0][0] == 'cd' and len(segments[0]) == 2:
                    cwd = os.path.normpath(os.path.join(cwd, segments[0][1])).replace(os.sep, '/')
                    continue
                found = [(s, classify(s)) for s in segments]
                found = [(s, slot, eco) for s, (slot, eco) in found if slot]
                if not found:
                    continue
                if re.search(r'[$`]', cwd) or re.search(r'\$\{\{|\$\{?(?:RUNNER|GITHUB|CI)_', line) or cwd.startswith(('..', '/')) or len(line) > 1000 or (cwd != '.' and cwd not in scan.dirs):
                    omitted += 1
                    continue
                base = next(((p or '.') for p in ancestors(cwd) if (p or '.') in report['_by_dir']), '.')
                unit = report['_by_dir'].get(base)
                if any(missing_script(unit if base == cwd else None, s) for s, _, _ in found) and segments[0][0] != 'cd':
                    omitted += 1
                    continue
                # A shell keyword or an open quote makes a line that cannot run alone.
                if re.match(r'^(?:if|then|else|elif|fi|for|while|do|done|case|esac|\{|\}|\()\b|^[({]', line) or re.search(r'(?:\bthen|\bdo|\{|\|\||&&|\|)$', line):
                    if len(segments) == 1 or not segments:
                        omitted += 1
                        continue
                    line = ' '.join(quote(a) for a in found[0][0])
                    found = found[:1]
                # "pnpm lint" and "pnpm run lint" are one command.
                call = re.match(r'(pnpm|yarn|bun) ([\w:.-]+)$', line)
                if call and unit and call[2] in (unit.get('_scripts') or {}):
                    line = '%s run %s' % call.groups()
                if cwd != base:
                    line = '(cd %s && %s)' % (quote(cwd[len(base) + 1:] if base != '.' else cwd), line)
                for _, slot, eco in found:
                    report['_ci_tools'].add((base, slot, eco))
                    add_command(report, base, slot, line, rel)
    if omitted:
        scan.limit('%s omitted (matrix or template expressions, or directories and scripts not in this tree)' % plural(omitted, 'CI command'))


def git_location(root):
    """(work tree, index file) of the repository around root, without running git."""
    folder = root
    for _ in range(40):
        marker = folder / '.git'
        if marker.is_symlink():
            return None, None
        if marker.is_dir():
            return folder, marker / 'index'
        if marker.is_file():
            try:
                match = re.match(r'gitdir:\s*(.+)', marker.read_bytes()[:4096].decode('utf-8', errors='replace').strip())
            except OSError:
                match = None
            return (folder, Path(os.path.join(str(folder), match[1])) / 'index') if match else (None, None)
        if folder.parent == folder:
            break
        folder = folder.parent
    return None, None


def tracked_envs(scan, index):
    """.env paths in a git index (v2-v4), read as data; git and hooks never run."""
    try:
        fd = os.open(str(index), os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0))
        with os.fdopen(fd, 'rb') as handle:
            if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                scan.warn('I/O', '.git/index', 'not a regular git index; tracked .env status unknown')
                return set()
            raw = handle.read(MAX_INDEX_BYTES + 1)
    except (FileNotFoundError, NotADirectoryError):
        return set()
    except OSError:
        scan.warn('I/O', '.git/index', 'cannot check tracked .env files')
        return set()
    if len(raw) > MAX_INDEX_BYTES:
        scan.limit('git index larger than %d MB: tracked .env files not checked' % (MAX_INDEX_BYTES >> 20), True)
        return set()
    version, count = struct.unpack('!II', raw[4:12]) if len(raw) >= 12 and raw[:4] == b'DIRC' else (0, 0)
    if version not in (2, 3, 4):
        scan.warn('parse', '.git/index', 'invalid git index; tracked .env status unknown')
        return set()
    if version != 4 and b'.env' not in raw:
        return set()
    result, offset, previous = set(), 12, b''
    for _ in range(count):
        start = offset
        if offset + 62 > len(raw):
            scan.warn('parse', '.git/index', 'truncated git index')
            break
        flags = (raw[offset + 60] << 8) | raw[offset + 61]
        offset += 64 if flags & 0x4000 and version >= 3 else 62
        if version == 4:  # Prefix-compressed names: varint of bytes to drop, then the suffix.
            strip = raw[offset] & 0x7f
            while raw[offset] & 0x80 and offset + 1 < len(raw):
                offset += 1
                strip = ((strip + 1) << 7) | (raw[offset] & 0x7f)
            offset += 1
        end = raw.find(b'\0', offset)
        if end < 0:
            break
        name = raw[offset:end]
        if version == 4:
            name = previous[:len(previous) - strip] + name
            previous, offset = name, end + 1
        else:
            offset = start + ((end + 1 - start + 7) // 8) * 8
        if is_env(name.rsplit(b'/', 1)[-1].decode('utf-8', errors='replace')):
            result.add(name.decode('utf-8', errors='replace'))
    return result


def is_env(name):
    return (name == '.env' or name.startswith('.env.')) and not re.search(r'[._-](?:example|sample|template|dist|defaults|schema|vault)$', name)


def env_warnings(scan):
    top, index = git_location(scan.root)
    prefix = scan.root.relative_to(top).as_posix() if top else ''
    prefix = '' if prefix in ('', '.') else prefix + '/'
    tracked = {t[len(prefix):] for t in tracked_envs(scan, index) if t.startswith(prefix)} if index else set()
    rules = {(prefix + base).strip('/'): r for base, r in scan.ignores.items()}
    for parent in ancestors(prefix.strip('/')) if prefix else ():
        if parent == prefix.strip('/'):
            continue
        path = Path(top) / parent / '.gitignore'
        try:
            if path.is_file() and not path.is_symlink() and path.stat().st_size <= MAX_FILE_BYTES:
                rules[parent] = ignore_rules(path.read_bytes().decode('utf-8', errors='replace'))
        except OSError:
            continue
    present = {f for f in scan.files if is_env(f.rsplit('/', 1)[-1])}
    for rel in sorted(present | tracked):
        if rel in tracked:
            scan.warn('S11', rel, '.env file is tracked by git (values not read)')
        elif not is_ignored(prefix + rel, False, rules):
            scan.warn('S11', rel, '.env file not covered by .gitignore (values not read)')


TOPICS = [
    ('references/api-design.md', ['http-api', 'graphql', 'grpc', 'websocket', 'file-upload'], 1.0),
    ('references/data-access.md', ['database', 'cache'], 1.0),
    ('references/auth-identity.md', ['auth'], 1.0),
    ('references/concurrency-resilience.md', ['money-or-stock', 'background-jobs'], 0.9),
    ('references/client-side.md', ['browser-ui', 'mobile-ui'], 1.0),
    ('references/llm-apps.md', ['llm'], 1.0),
    ('references/security.md', ['outbound-http', 'file-upload'], 0.7),
    # Packaging matters when a task touches it, so it never displaces a product topic.
    ('references/supply-chain-deploy.md', ['docker', 'ci', 'infrastructure-as-code'], 0.0),
]


def choose_references(report):
    counts = {l['name']: l['files'] for l in report['languages']}
    total = sum(counts.values()) or 1
    # A manifest makes its language part of the project even before the first file exists.
    declared = {l for u in report['units'] if not u['_example'] for l in u['_declared']} | report['_new_languages']
    main, minor = collections.OrderedDict(), collections.OrderedDict()
    for name in sorted(set(counts) | declared, key=lambda n: (-report['_core_counts'].get(n, 0), n)):
        if name not in LANG_REFS:
            if name != 'SQL':
                report['uncovered_languages'].append(name)
            continue
        path = 'references/lang/%s.md' % LANG_REFS[name]
        share = report['_core_counts'].get(name, 0) / total
        (main if share >= 0.05 or (name in declared and (share >= 0.02 or total < 50)) else minor).setdefault(path, []).append(name)
    if not main and minor:
        main, minor = minor, main
    refs = [dict(path=p, reasons=r) for p, r in main.items()]
    report['references_if_touched'] = [
        dict(path=p, reasons=['%s, %s' % (n, plural(counts[n], 'file')) if n in counts else n + ', manifest only' for n in r]) for p, r in minor.items() if p not in main]
    scores, topics = report['_scores'], []
    for order, (path, surfaces, factor) in enumerate(TOPICS):
        reasons = [s for s in surfaces if scores[s]]
        if reasons and not (path.endswith('api-design.md') and reasons == ['file-upload']):
            topics.append((-factor * sum(min(scores[s], 6) for s in reasons), order, path, reasons))
    for _, _, path, reasons in sorted(topics):
        if path == 'references/data-access.md' and 'SQL' in counts:
            reasons = reasons + ['SQL files']
        refs.append(dict(path=path, reasons=reasons))
    if len(refs) > 8:
        report['limits'].append('%s: %s' % (plural(len(refs) - 8, 'more reference') + (' applies' if len(refs) == 9 else ' apply'), ', '.join(r['path'] for r in refs[8:])))
    report['references'] = refs[:8]


def plural(count, noun):
    return '%d %s%s' % (count, noun, '' if count == 1 else 's')


PLATFORM_DIRS = ('android', 'ios', 'macos', 'linux', 'windows', 'web')


LANG_FAMILY = {'JavaScript': {'TypeScript', 'Vue', 'Svelte', 'Astro'}, 'Java': {'Kotlin', 'Scala', 'Groovy'}, 'Kotlin': {'Java'},
               'C#': {'F#'}, 'F#': {'C#'}, 'Swift': {'Objective-C'}, 'C++': {'C'}, 'C': {'C++'}}


def count_languages(files):
    counts = collections.Counter()
    for rel in files:
        name = rel.rpartition('/')[2]
        lang = EXTENSIONS.get(ext(name))
        # Minified bundles are output and Gradle scripts are build files, not project source.
        if lang and not name.endswith(('.min.js', '.bundle.js', '.min.mjs', '.gradle.kts')) and '.xcodeproj/' not in rel:
            counts['.h' if name.endswith('.h') else lang] += 1
    headers = counts.pop('.h', 0)
    if headers:
        counts['C' if counts['C'] else 'C++' if counts['C++'] else 'Objective-C' if counts['Objective-C'] else 'C'] += headers
    return collections.Counter({k: v for k, v in counts.items() if v})


def ranked(counts):
    return sorted(counts, key=lambda n: (-counts[n], n))


def new_unit(path):
    return dict(path=path, manifests=[], languages=[], managers=[], frameworks=[], _deps={}, _dep_count=0, _data=set(),
                _workspace=set(), _targets={}, _library=False, _root=None, _declared=[], _own_code=0, _tests=False, _tests_own=False, _api=False,
                _example=any(p in NON_PRODUCT for p in path.lower().split('/')))


def discover_units(scan):
    """Directories with manifests, minus the platform shells of a mobile app."""
    by_dir, notes = {}, []
    manifests = [f for f in sorted(scan.files) if manifest_kind(f) and unit_dir(f).count('/') + (unit_dir(f) != '.') <= scan.depth]
    mobile = set()
    for rel in manifests:
        if rel.endswith('pubspec.yaml') and re.search(r'^\s+sdk:\s*flutter', scan.read(rel), re.M):
            mobile.add(unit_dir(rel))
        elif rel.rpartition('/')[2] == 'package.json' and re.search(r'"(?:react-native|expo|@capacitor/core)"', scan.read(rel)):
            mobile.add(unit_dir(rel))
    shells, addons = collections.OrderedDict(), 0
    for rel in manifests:
        base = unit_dir(rel)
        app = next((p or '.' for p in ancestors(base) if (p or '.') in mobile and (p or '.') != base), None)
        if app is not None:
            local = base[len(app) + 1:] if app != '.' else base
            if local.split('/')[0] in PLATFORM_DIRS:
                shells.setdefault(app, set()).add(local.split('/')[0])
                continue
        if rel.endswith('pyproject.toml') and join_rel(base, '__manifest__.py') in scan.files:
            obj = parse_data(scan, rel, 'toml')
            if not set(obj) - {'build-system'}:
                addons += 1
                continue
        unit = by_dir.setdefault(base, new_unit(base))
        unit['manifests'].append(rel)
    for app, folders in shells.items():
        notes.append('%s: platform folders are part of this app, not units (%s)' % (app, ', '.join(sorted(folders))))
    if addons:
        notes.append('%d Odoo add-ons whose pyproject.toml only names a build backend are not listed as units' % addons)
    return by_dir, notes, mobile


def link_workspaces(report):
    """unit['_root']: the workspace root whose build commands already cover the unit."""
    for unit in report['units']:
        for item in unit['managers']:
            eco = item['ecosystem']
            for parent in list(ancestors(unit['path']))[1:] if unit['path'] != '.' else []:
                other = report['_by_dir'].get(parent or '.')
                if other is not None and eco in other['_workspace']:
                    unit['_root'] = other
                    break


def lock_warning(scan, unit, item):
    eco = item['ecosystem']
    if eco not in LOCKS or item['lockfile'] or unit['_example'] or not unit['_dep_count']:
        return  # Nothing is declared, so there is nothing to lock.
    name = next((f for f in unit['manifests'] if manifest_kind(f)[0] == eco), '').rpartition('/')[2]
    expected = next((n for n, m in LOCKS[eco] if m == item['manager']), LOCKS[eco][0][0])
    ignored = is_ignored(join_rel(unit['path'], expected), False, scan.ignores)
    suffix = ' (%s is listed in .gitignore)' % expected if ignored and not unit['_library'] else ''
    if unit['_library']:
        message = 'no lockfile (fine for a library, required for an application)'
    elif eco in ('gradle', 'dotnet'):
        if unit['_root'] is not None:
            return
        message = 'no %s (dependency locking is opt-in here; required for reproducible application builds)' % expected
    elif eco == 'python' and name.endswith('.txt'):
        message = '%s without a lockfile (no hashes and no transitive pins)' % name
    else:
        message = '%s without a lockfile' % name
    scan.warn('S17', unit['path'], message + suffix)


BUILTIN_TESTS = {'dart', 'elixir', 'dotnet', 'swift', 'go', 'java', 'gradle', 'cmake', 'meson'}


def test_warnings(scan, report):
    """A gap is a missing command, or a built-in runner with nothing to run."""
    defined = report.get('_defined_slots', set())
    placeholders = {w['path'] for w in scan.warnings if w['rule'] == 'verification gap'}
    listed = [u for u in report['units'] if not u['_example']] or report['units']
    for unit in listed:
        ecosystems = {m['ecosystem'] for m in unit['managers']}
        own = unit['_own_code']
        if any(m in placeholders for m in unit['manifests']) or (not own and unit['path'] != '.') or 'rust' in ecosystems:
            continue
        if unit['_root'] is not None and (unit['_root']['path'], 'test') in defined and unit['_tests']:
            continue
        if ecosystems & BUILTIN_TESTS:
            if not unit['_tests']:
                scan.warn('verification gap', unit['path'], 'no test files found')
        elif (unit['path'], 'test') in report['_default_tests'] and unit['_tests']:
            continue  # The declared test runner has tests to run.
        elif (unit['path'], 'test') not in defined:
            parent_runs = any((p or '.', 'test') in defined for p in list(ancestors(unit['path']))[1:]) if unit['path'] != '.' else False
            if own or not any((u['path'], 'test') in defined for u in listed):
                scan.warn('verification gap', unit['path'], 'no test command found' + (' (a parent directory defines one)' if parent_runs else ''))
    loose = report['_loose_code'] and '.' not in report['_by_dir']
    if (loose and not any(slot == 'test' for _, slot in defined)) or not report['units']:
        scan.warn('verification gap', '.', 'no test command found')


def version_warnings(scan, report):
    for item in report['versions']:
        floor = OLDEST_SUPPORTED.get(item['name'])
        state = support_status(item['version'], floor) if floor and is_product(item['file']) else None
        if state == 'below':
            scan.warn('S17', item['file'], '%s %s is below the oldest supported line as of 2026-12 (%s)' % (item['name'], item['version'], floor))
        elif state == 'allows':
            pinned = any(v['name'] == item['name'] and v is not item and usable_version(v['version']) and '>' not in v['version'] and
                         not below_line(v['version'], floor) for v in report['versions'])
            if not pinned:
                scan.warn('S17', item['file'], '%s %s allows releases below the oldest supported line as of 2026-12 (%s)' % (item['name'], item['version'], floor))
    for unit in report['units']:
        seen = set()
        for dep in unit['frameworks'] if not unit['_example'] else []:
            name = dep['name'].lower()
            key = ('spring-boot' if name.startswith('org.springframework.boot') else
                   'symfony' if name in ('symfony/framework-bundle', 'symfony/symfony') else name)
            floor = OLDEST_SUPPORTED.get(key)
            if floor and key not in seen and below_line(dep['version'], floor):
                seen.add(key)
                scan.warn('S17', dep['file'], '%s %s is below the oldest supported line as of 2026-12 (%s)' % (key, dep['version'], floor))


def build_report(root, depth=5, max_files=60000, no_toolchains=False,
                 probe_path=None, candidate_roots=None, runner=None):
    root = Path(root).resolve()
    if not root.is_dir():
        raise OSError('project directory does not exist or is not a directory')
    # An empty accessible directory is valid, an unreadable root is an error.
    with os.scandir(str(root)):
        pass
    scan = Scanner(root, depth, max_files)
    scan.walk()
    scan.note_skips()
    by_dir, notes, mobile = discover_units(scan)
    counts = count_languages(scan.files)
    report = dict(root=str(root), languages=[dict(name=n, files=counts[n]) for n in ranked(counts)], units=[], versions=[], data=[],
                  infrastructure=[], architecture_hints=[], surfaces=[], commands=[],
                  warnings=scan.warnings, references=[], references_if_touched=[], uncovered_languages=[],
                  limits=scan.limits, toolchains=[], _markers={}, _data=set(), _by_dir=by_dir, _ci_tools=set(), _default_tests=set(),
                  _new_languages=set())
    for note in notes:
        scan.limit(note)
    # Example and fixture projects are listed last, so they never hide the product.
    report['units'] = [by_dir[d] for d in sorted(by_dir, key=lambda d: (by_dir[d]['_example'], d != '.', d))]
    owned, report['_loose_code'] = collections.defaultdict(list), False
    for rel in scan.files:
        owner = next(((p or '.') for p in ancestors(rel.rpartition('/')[0]) if (p or '.') in by_dir), None)
        if owner is None:
            report['_loose_code'] = report['_loose_code'] or ext(rel) in EXTENSIONS
        else:
            owned[owner].append(rel)
            if is_test_file(rel.rpartition('/')[2]) or {'test', 'tests', 'spec', '__tests__'} & set(rel.split('/')[:-1]):
                if ext(rel) in EXTENSIONS:
                    by_dir[owner]['_tests_own'] = True
                    for parent in ancestors(owner):
                        if (parent or '.') in by_dir:
                            by_dir[parent or '.']['_tests'] = True
    for unit in report['units']:
        local = count_languages(owned[unit['path']])
        unit['_own_code'] = sum(local.values())
        kinds = [manifest_kind(f) for f in unit['manifests']]
        for eco, language in kinds:
            if not any(m['ecosystem'] == eco for m in unit['managers']):
                info = manager_for(scan, unit['path'], eco)
                if eco == 'python' and not info['lockfile']:
                    tool = table(parse_data(scan, join_rel(unit['path'], 'pyproject.toml'), 'toml'), 'tool') if join_rel(unit['path'], 'pyproject.toml') in scan.files else {}
                    info['manager'] = next((p for p in ('uv', 'poetry', 'pdm') if p in tool), 'pipenv' if join_rel(unit['path'], 'Pipfile') in unit['manifests'] else 'pip')
                unit['managers'].append(info)
        total = sum(local.values())
        manifest_languages = [l for eco, l in kinds if eco not in GENERIC_BUILD] or ([l for _, l in kinds] if not total else [])
        unit['languages'] = [n for n in ranked(local) if local[n] >= 0.05 * total or n in manifest_languages]
        for language in manifest_languages:
            if not (LANG_FAMILY.get(language, set()) | {language}) & set(unit['languages']):
                unit['languages'].append(language)
        family = set().union(*[LANG_FAMILY.get(l, set()) | {l} for l in manifest_languages]) if manifest_languages else set()
        unit['_declared'] = [n for n in unit['languages'] if n in family and (local[n] or not total)]
        for rel in unit['manifests']:
            try:
                parse_manifest(scan, report, unit, rel, manifest_kind(rel)[0])
            except (ValueError, TypeError, AttributeError, KeyError, IndexError, RecursionError, OverflowError):
                scan.warn('parse', rel, 'unsupported or malformed manifest structure')
        unit['_api'] = any(row and 'http-api' in row[1] for row in unit['_deps'].values())
    if not counts:
        report['_new_languages'] = {l for u in report['units'] for l in u['languages']}
    core = [f for f in scan.files if not any(f.startswith(join_rel(app, d + '/')) for app in mobile for d in PLATFORM_DIRS)] if mobile else scan.files
    report['_core_counts'] = count_languages(core)
    link_workspaces(report)
    if not report['units'] and counts:
        unit = by_dir['.'] = new_unit('.')
        unit.update(languages=ranked(counts), _own_code=sum(counts.values()), _tests=any(is_test_file(f.rpartition('/')[2]) for f in scan.files))
        report['units'].append(unit)
    for unit in report['units']:
        for item in unit['managers']:
            lock_warning(scan, unit, item)
        locks = [n for n, _ in LOCKS['node'] if join_rel(unit['path'], n) in scan.files and n != 'bun.lockb']
        if len(locks) > 1:
            scan.warn('S17', unit['path'], 'several lockfiles (%s): keep the one of the package manager in use' % ', '.join(locks))
    extract_versions(scan, report)
    evidence(scan, report)
    for marker in sorted(report['_markers']):
        rel = report['_markers'][marker]
        unit = owner_unit(report, rel) or (report['units'][0] if report['units'] else None)
        if unit and not any(f['name'].lower() == marker.lower() for f in unit['frameworks']):
            unit['frameworks'].append(dict(name=marker, version='*', file=rel, _order=('', 0)))
    architecture(scan, report)
    for unit in report['units']:  # Targets first: CI lines are checked against them.
        for filename, tool in (('Makefile', 'make'), ('GNUmakefile', 'make'), ('justfile', 'just'), ('Justfile', 'just'), ('.justfile', 'just')):
            rel = join_rel(unit['path'], filename)
            if rel in scan.files:
                unit['_targets'].setdefault(tool, set()).update(task_targets(scan.read(rel), tool))
    ci_commands(scan, report)
    for unit in report['units']:
        project_commands(scan, report, unit)
    # A project command replaces the default of the same unit and slot.
    defined = report.get('_defined_slots', set())
    report['commands'] = [c for c in report['commands'] if not c['default'] or (c['unit'], c['slot']) not in defined or c['slot'] in ('install', 'audit')]
    test_warnings(scan, report)
    env_warnings(scan)
    version_warnings(scan, report)
    choose_references(report)
    if not no_toolchains:
        report['toolchains'] = probe_toolchains(report, os.environ.get('PATH', '') if probe_path is None else probe_path,
                                               default_candidate_roots() if candidate_roots is None else candidate_roots,
                                               runner or run_version)
    order = {u['path']: i for i, u in enumerate(report['units'])}
    report['commands'].sort(key=lambda c: (order.get(c['unit'], -1), SLOTS.index(c['slot']), c['default'], command_rank(c), c['command']))
    runtime = {n: i for i, n in enumerate(('node', 'npm', 'pnpm', 'yarn', 'bun', 'python', 'go', 'rust', 'rust edition', 'java', 'kotlin', 'php', 'ruby', 'dotnet',
                                           'swift', 'dart', 'flutter', 'elixir'))}
    report['versions'].sort(key=lambda v: (v['name'].startswith('image '), runtime.get(v['name'], 99), v['name'], not is_product(v['file']), v['file'].count('/'), v['file'], v['version']))
    report['warnings'].sort(key=lambda w: (w['rule'], w['path'], w['message']))
    if len(report['units']) > UNIT_CAP:
        scan.limit('%d units not shown (cap %d); --json lists all' % (len(report['units']) - UNIT_CAP, UNIT_CAP))
    report['_truncated'] = scan.truncated
    for unit in report['units']:
        unit['frameworks'].sort(key=lambda f: (f['_order'], f['name'].lower(), f['file'], f['version']))
        for framework in unit['frameworks']:
            framework.pop('_order')
        for key in [k for k in unit if k.startswith('_')]:
            unit.pop(key)
    for key in [k for k in report if k.startswith('_') and k != '_truncated']:
        report.pop(key)
    return report


def command_rank(entry):
    """Exact names before variants ("test" before "test:load"), CI evidence before both."""
    ci = bool(re.search(r'\.github/|\.gitlab-ci|\.circleci/', entry['source']))
    last = re.split(r'\s+', entry['command'])[-1]
    return (not ci or ', ' not in entry['source'], bool(re.search(r'[:_-]', last)) or len(entry['command']) > 60, not ci, len(entry['command']))


ALLOWED_EXECUTABLES = set('''java javac mvn gradle node npm pnpm yarn bun deno tsc
 python3 uv pip ruby bundle gem php composer go rustc cargo dotnet swift dart
 flutter elixir mix kotlinc gcc cc clang cmake make sqlite3 psql docker podman'''.split())
LANG_TOOLS = {
    'JavaScript': ('node', 'node'), 'TypeScript': ('node', 'node'),
    'Vue': ('node', 'node'), 'Svelte': ('node', 'node'), 'Astro': ('node', 'node'),
    'Python': ('python3', 'python'), 'Java': ('java', 'java'),
    'Kotlin': ('java', 'java'), 'Ruby': ('ruby', 'ruby'), 'PHP': ('php', 'php'),
    'Go': ('go', 'go'), 'Rust': ('rustc', 'rust'), 'C#': ('dotnet', 'dotnet'),
    'Swift': ('swift', 'swift'), 'C': ('clang', 'c'), 'C++': ('clang', 'c++'),
    'Dart': ('dart', 'dart'), 'Elixir': ('elixir', 'elixir'), 'SQL': ('sqlite3', 'sql'),
}
VERSION_FLAGS = dict(java='-version', javac='-version', go='version',
                     kotlinc='-version', php='--version', sqlite3='--version')
DOCKER_IMAGES = dict(node='node', python='python', java='eclipse-temurin',
                     ruby='ruby', php='php', go='golang', rust='rust',
                     dotnet='mcr.microsoft.com/dotnet/sdk', swift='swift',
                     dart='dart', elixir='elixir')


def inside(path, root):
    """True when a path lies under root, literally or after following links."""
    try:
        base = os.path.realpath(str(root)).rstrip('/') + '/'
        return any((c + '/').startswith(base) for c in (os.path.abspath(str(path)), os.path.realpath(str(path))))
    except (ValueError, OSError, RuntimeError):
        return False


def trusted_toolchain(executable):
    """Trust installed toolchain locations, not a filename supplied by PATH."""
    path = Path(executable)
    if path.name not in ALLOWED_EXECUTABLES and str(path) != '/usr/libexec/java_home':
        return False
    try:
        resolved = path.resolve(strict=True)
        # Shims may load arbitrary user configuration or dispatch through PATH.
        if 'shims' in path.parts or 'shims' in resolved.parts:
            return False
        home = Path.home()
        roots = [Path(p) for p in ('/usr/bin', '/bin', '/usr/libexec',
                 '/usr/local/Cellar', '/opt/homebrew/Cellar', '/usr/local/go',
                 '/Library/Java/JavaVirtualMachines', '/Library/Developer/CommandLineTools',
                 '/Applications/Xcode.app/Contents/Developer/Toolchains')]
        roots += [home / p for p in ('.nvm/versions/node', '.rustup/toolchains',
                  '.pyenv/versions', '.rbenv/versions', '.asdf/installs',
                  '.local/share/mise/installs', '.mise/installs',
                  '.sdkman/candidates', '.local/share/fnm/node-versions',
                  '.fnm/node-versions', '.volta/tools/image', '.dotnet',
                  'Library/Application Support/fnm/node-versions',
                  'Library/Application Support/mise/installs')]
        # rustup proxies can dispatch to linked project toolchains; probe the
        # resolved native installations discovered under .rustup instead.
        if resolved.name == 'rustup':
            return False
        for root in roots:
            try:
                # Resolve kegs/current symlinks, but never expand the trusted root
                # itself into an arbitrary location supplied via environment.
                resolved.relative_to(root)
                return resolved.is_file()
            except ValueError:
                continue
        return False
    except (OSError, RuntimeError, ValueError):
        return False


def default_candidate_roots():
    home = Path.home()
    roots = [Path('/opt/homebrew/opt'), Path('/usr/local/opt'),
             Path('/Library/Java/JavaVirtualMachines'),
             Path('/Applications/Xcode.app/Contents/Developer/Toolchains'),
             Path('/Library/Developer/CommandLineTools/usr/bin')]
    for suffix in ('.local/share/mise/installs', '.local/share/mise/shims',
                   '.mise/installs', '.mise/shims', '.asdf/installs', '.asdf/shims',
                   '.sdkman/candidates', '.rbenv/versions', '.rbenv/shims',
                   '.pyenv/versions', '.pyenv/shims', '.nvm/versions/node',
                   '.local/share/fnm/node-versions', 'Library/Application Support/fnm/node-versions',
                   '.fnm/node-versions', '.volta/tools/image', '.volta/bin',
                   '.rustup/toolchains', '.cargo/bin', '.dotnet',
                   'Library/Application Support/mise/installs', '.local/bin'):
        roots.append(home / suffix)
    for variable in ('MISE_DATA_DIR', 'ASDF_DATA_DIR', 'SDKMAN_DIR', 'RBENV_ROOT',
                     'PYENV_ROOT', 'NVM_DIR', 'FNM_DIR', 'VOLTA_HOME', 'RUSTUP_HOME'):
        value = os.environ.get(variable)
        if value:
            roots.append(Path(value))
    return roots


def discover_candidates(tools, path_value, roots, project, limits):
    candidates = {tool: [] for tool in tools}
    for tool in sorted(tools):
        # Explicit PATH parameter makes discovery deterministic in tests.
        found = shutil.which(tool, path=path_value)
        if found and not inside(found, project):
            candidates[tool].append((str(Path(found).absolute()), 'PATH'))
        # which() alone stops on a malicious project-local entry: continue safely.
        for directory in path_value.split(os.pathsep):
            folder = Path(directory or os.curdir)
            if inside(folder, project):
                continue
            candidate = folder / tool
            try:
                if candidate.is_file() and os.access(str(candidate), os.X_OK) and not inside(candidate, project):
                    pair = (str(candidate.absolute()), 'PATH')
                    if pair not in candidates[tool]:
                        candidates[tool].append(pair)
            except OSError:
                continue
    entries, directories = 0, 0
    visited = set()
    pending = [(Path(r), 0) for r in reversed(list(roots))]
    while pending:
        folder, depth = pending.pop()
        try:
            resolved = str(folder.resolve())
            if resolved in visited or inside(folder, project):
                continue
            visited.add(resolved)
            if not folder.is_dir():
                continue
            directories += 1
            if directories > 4000:
                limits.append('toolchain directory cap reached (4000)')
                break
            with os.scandir(str(folder)) as stream:
                children = []
                for entry in stream:
                    entries += 1
                    if entries > 30000:
                        break
                    children.append(entry)
            if entries > 30000:
                limits.append('toolchain entry cap reached (30000)')
                break
            # Newer version directories first when the probe cap applies.
            children.sort(key=lambda e: (padded(numeric(e.name)), e.name), reverse=True)
            subdirs = []
            for entry in children:
                if entry.name in tools and entry.name in ALLOWED_EXECUTABLES:
                    if os.path.isfile(entry.path) and os.access(entry.path, os.X_OK) and not inside(entry.path, project):
                        pair = (entry.path, 'local install')
                        if pair not in candidates[entry.name]:
                            candidates[entry.name].append(pair)
                elif depth < 7 and entry.name not in ('node_modules', 'lib', 'share', 'include', 'src', 'doc', 'docs', 'man', 'jmods', 'legal'):
                    if entry.is_dir(follow_symlinks=True):
                        subdirs.append((Path(entry.path), depth + 1))
            pending.extend(reversed(subdirs))
        except (OSError, RuntimeError):
            continue
    for tool, found in candidates.items():
        # Same binary via opt/current/version aliases is probed once.
        seen, unique = set(), []
        for candidate, source in found:
            resolved = str(Path(candidate).resolve())
            if resolved not in seen:
                seen.add(resolved)
                unique.append((candidate, source))
        if len(unique) > 8:
            limits.append('toolchain candidate cap for %s (%d omitted)' % (tool, len(unique) - 8))
        candidates[tool] = unique[:8]
    return candidates


def run_version(executable, flags, timeout=5):
    """Probe trusted external toolchains with closed stdin and bounded output/time.

    A temporary cwd prevents shims from loading the inspected project's config.
    No shell, package installation, init script, or project wrapper is run.
    """
    if not trusted_toolchain(executable):
        return dict(status='rejected', output='')
    return _bounded_version(executable, flags, timeout)


def _bounded_version(executable, flags, timeout):
    """Execute an already trusted probe; separate for isolated process tests."""
    import selectors
    import signal
    with tempfile.TemporaryDirectory(prefix='stack-probe-') as temp:
        env = os.environ.copy()
        for key in ('NODE_OPTIONS', 'NODE_PATH', 'RUBYOPT', 'RUBYLIB', 'PYTHONPATH',
                    'PYTHONSTARTUP', 'JAVA_TOOL_OPTIONS', 'JDK_JAVA_OPTIONS',
                    '_JAVA_OPTIONS', 'CLASSPATH', 'BASH_ENV', 'ENV',
                    'DOTNET_STARTUP_HOOKS', 'ERL_AFLAGS', 'ERL_FLAGS',
                    'ELIXIR_ERL_OPTIONS', 'ERL_ZFLAGS', 'ERL_LIBS', 'ERL_ROOTDIR',
                    'JAVA_HOME', 'JAVA_OPTS', 'JAVACMD', 'KOTLIN_OPTS', 'KOTLIN_HOME',
                    'GOTOOLCHAIN', 'GOROOT', 'PHPRC', 'PHP_INI_SCAN_DIR',
                    'PYTHONHOME', 'RUSTUP_TOOLCHAIN', 'RUSTUP_HOME',
                    'DEVELOPER_DIR', 'TOOLCHAINS', 'SDKROOT',
                    'FLUTTER_ROOT', 'DART_SDK', 'DART_VM_OPTIONS', 'DART_VM_FLAGS'):
            env.pop(key, None)
        for key in list(env):
            if key.startswith(('DYLD_', 'LD_', 'DOTNET_', 'COMPlus_', 'CORECLR_', 'COR_')):
                env.pop(key)
        env['PATH'] = os.pathsep.join([str(Path(executable).resolve().parent), '/usr/bin', '/bin', '/usr/sbin', '/sbin'])
        env.update(CI='1', NO_UPDATE_NOTIFIER='1', DO_NOT_TRACK='1',
                   HOMEBREW_NO_AUTO_UPDATE='1', RUSTUP_AUTO_INSTALL='0',
                   RUSTUP_NO_UPDATE_CHECK='1', MISE_AUTO_INSTALL='0',
                   DART_SUPPRESS_ANALYTICS='true', FLUTTER_SUPPRESS_ANALYTICS='true',
                   PUB_CACHE=temp, GOCACHE=temp, CLANG_MODULE_CACHE_PATH=temp,
                   SWIFT_MODULECACHE_PATH=temp, XDG_CACHE_HOME=temp,
                   XDG_CONFIG_HOME=temp, XDG_DATA_HOME=temp,
                   GRADLE_USER_HOME=temp, npm_config_cache=temp,
                   GOTOOLCHAIN='local', PHP_INI_SCAN_DIR='',
                   DOTNET_CLI_HOME=temp, DOTNET_SKIP_FIRST_TIME_EXPERIENCE='1',
                   DOTNET_CLI_TELEMETRY_OPTOUT='1')
        try:
            arguments = (['-n'] if Path(executable).name == 'php' else []) + list(flags)
            proc = subprocess.Popen([str(executable)] + arguments, stdin=subprocess.DEVNULL,
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                    cwd=temp, env=env, start_new_session=True)
        except OSError:
            return dict(status='unavailable', output='')
        chunks, total, status = [], 0, 'ok'
        selector = selectors.DefaultSelector()
        try:
            selector.register(proc.stdout, selectors.EVENT_READ)
            deadline = time.monotonic() + timeout
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    status = 'timeout'
                    break
                ready = selector.select(min(remaining, 0.1))
                if ready:
                    block = os.read(proc.stdout.fileno(), min(4096, 32769 - total))
                    if not block:
                        break
                    chunks.append(block)
                    total += len(block)
                    if total > 32768:
                        status = 'output cap'
                        break
            if status != 'ok':
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            try:
                proc.wait(timeout=max(0.01, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                status = 'timeout'
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                proc.wait(timeout=1)
        finally:
            selector.close()
            proc.stdout.close()
        if proc.returncode and status == 'ok':
            status = 'failed'
        return dict(status=status, output=b''.join(chunks)[:32768].decode('utf-8', errors='replace'))


def version_from_output(tool, output):
    patterns = {
        'java': r'(?:openjdk|java)\s+(?:version\s+)?["\']?([\d][\w.+_-]*)',
        'go': r'\bgo(\d+\.\d+(?:\.\d+)?)',
        'kotlinc': r'kotlinc(?:-jvm)?\s+([\d.]+)',
        'python3': r'Python\s+([\d.]+)', 'elixir': r'Elixir\s+([\d.]+)',
        'rustc': r'rustc\s+([\d.]+)',
        'node': r'^\s*v(\d+\.\d+(?:\.\d+)?)\s*$',
        'php': r'^PHP\s+(\d+\.\d+(?:\.\d+)?)',
        'ruby': r'^ruby\s+(\d+\.\d+(?:\.\d+)?)',
        'swift': r'\bSwift version\s+(\d+\.\d+(?:\.\d+)?)',
        'clang': r'\bclang version\s+(\d+\.\d+(?:\.\d+)?)',
        'gcc': r'(?:clang version\s+|^gcc[^\n]*?\)\s*)(\d+\.\d+(?:\.\d+)?)',
        'cc': r'(?:clang version\s+|^cc[^\n]*?\)\s*)(\d+\.\d+(?:\.\d+)?)',
        'dotnet': r'^\s*(\d+\.\d+(?:\.\d+)?)\s*$',
        'dart': r'Dart SDK version:\s*(\d+\.\d+(?:\.\d+)?)',
        'flutter': r'^Flutter\s+(\d+\.\d+(?:\.\d+)?)',
    }
    match = re.search(patterns.get(tool, r'(?<!\d)(\d+\.\d+(?:\.\d+)?(?:[._+-][\w.-]+)?)'), output, re.I | re.M)
    if not match:
        return ''
    value = match[1]
    if tool == 'java' and value.startswith('1.'):
        value = value[2:]
    return value


def satisfies_requirement(version, requirement):
    """Compare common numeric bounds; do not pretend to solve dynamic aliases."""
    found = padded(numeric(version))
    text = requirement['version'].strip()
    if not numeric(text) or not usable_version(text):
        return True
    # Go, Rust MSRV and Swift tools declarations are minimum versions. Bare
    # engine and version-manager versions select a release, not every newer one.
    # A build target and a container tag say what is deployed; a newer local tool builds it.
    name = Path(requirement['file']).name
    minimum = (name in ('go.mod', 'Cargo.toml', 'Package.swift', 'pom.xml') or is_dockerfile(name) or
               name.endswith(('.gradle', '.gradle.kts', '.csproj', '.fsproj')))
    if minimum:
        text = re.match(r'[^\s-]*', text).group(0) or text
    for alternative in text.split('||'):
        bounds = re.findall(r'(>=|<=|!=|==|~=|>|<|\^|~>|~|=)?\s*v?(\d+(?:\.\d+){0,3})(?:\.(?:x|\*))?', alternative)
        if not bounds:
            continue
        good = True
        for operator, number in bounds:
            parts = numeric(number)
            lower = padded(parts)
            if operator in ('==', '=') or (not operator and not minimum):
                good = good and tuple(found[:len(parts)]) == parts
            elif operator == '!=':
                good = good and tuple(found[:len(parts)]) != parts
            elif operator == '<':
                good = good and found < lower
            elif operator == '<=':
                good = good and found <= lower
            elif operator == '>':
                good = good and found > lower
            elif operator in ('^', '~', '~>', '~='):
                upper = list(lower)
                if operator == '^':
                    index = next((i for i, n in enumerate(parts) if n), len(parts) - 1)
                else:
                    index = max(0, len(parts) - (2 if operator in ('~>', '~=') else 1))
                upper[index] += 1
                upper[index + 1:] = [0] * (3 - index)
                good = good and lower <= found < tuple(upper)
            else:
                good = good and found >= lower
        if good:
            return True
    return False


def jdk_release(path):
    """JAVA_VERSION from the JDK's own release file: a JVM start costs far more."""
    try:
        with open(str(Path(path).resolve().parent.parent / 'release'), encoding='utf-8', errors='replace') as handle:
            match = re.search(r'^JAVA_VERSION="([^"]+)"', handle.read(8192), re.M)
            return match[1] if match else ''
    except OSError:
        return ''


def probe_toolchains(report, path_value, candidate_roots, runner):
    from concurrent.futures import ThreadPoolExecutor
    # Languages that are a marginal part of the project do not need a toolchain now.
    marginal = {r['path'] for r in report['references_if_touched']}
    names = [l['name'] for l in report['languages']]
    names += sorted({l for u in report['units'] for l in u['languages']} - set(names))
    names = [n for n in names if n not in report['uncovered_languages'] and
             'references/lang/%s.md' % LANG_REFS.get(n) not in marginal and (n != 'SQL' or LITE in report['data'])]
    if len(names) > 12:
        report['limits'].append('%d toolchain lines omitted (display cap 12)' % (len(names) - 12))
    requested = names[:12]
    if not requested:
        return []
    tools = {LANG_TOOLS[n][0] for n in requested if n in LANG_TOOLS} | {'docker', 'podman'}
    if any(name in ('C', 'C++') for name in requested):
        tools.update(('gcc', 'cc'))
    candidates = discover_candidates(tools, path_value, candidate_roots, report['root'], report['limits'])
    if 'java' in tools and Path('/usr/libexec/java_home').is_file() and not inside('/usr/libexec/java_home', report['root']):
        listing = runner('/usr/libexec/java_home', ['-V'], timeout=5)
        if listing['status'] == 'ok':
            for home in re.findall(r'(/[^\n]+/Contents/Home)\s*$', listing['output'], re.M):
                candidate = Path(home) / 'bin/java'
                if candidate.is_file() and not inside(candidate, report['root']):
                    candidates['java'].append((str(candidate), 'java_home'))
    def needs(runtime):
        return [dict(version=v['version'], file=v['file']) for v in report['versions']
                if v['name'] == runtime and usable_version(v['version']) and is_product(v['file'])]
    def binding(rows):
        # A container tag describes the deployment; project pins decide the local tool.
        return [r for r in rows if not is_dockerfile(Path(r['file']).name)] or rows
    requirements_by_tool = collections.defaultdict(list)
    for name in requested:
        tool, runtime = LANG_TOOLS.get(name, ('', name.lower()))
        requirements_by_tool[tool].extend(needs(runtime))
    def probe_tool(tool):
        deadline = time.monotonic() + 2
        records = []
        # The first PATH entry is what the shell runs; later ones are shadowed.
        choices = candidates[tool][:1] + sorted(candidates[tool][1:], key=lambda c: c[1] == 'PATH')
        def probe(choice):
            path, source = choice
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None
            installed = jdk_release(path) if tool == 'java' and trusted_toolchain(path) else ''
            response = dict(status='ok', output='java version "%s"' % installed) if installed else runner(
                path, [VERSION_FLAGS.get(tool, '--version')], timeout=remaining)
            return dict(tool=tool, path=path, source=source, status=response['status'],
                        version=version_from_output(tool, response.get('output', '')))
        # A fitting PATH tool needs no alternatives. Otherwise probe them side by
        # side, so one slow executable cannot use up the time of the others.
        records = [probe(choices[0])] if choices else []
        first = records[0] if records else None
        fits = first and first['status'] == 'ok' and first['version'] and all(
            satisfies_requirement(first['version'], r) for r in binding(requirements_by_tool[tool]))
        if choices[1:] and not fits:
            with ThreadPoolExecutor(max_workers=4) as others:
                records += list(others.map(probe, choices[1:]))
        if None in records:
            return [r for r in records if r], tool
        return records, tool if any(r['status'] == 'timeout' for r in records) else None
    with ThreadPoolExecutor(max_workers=16) as pool:
        batches = list(pool.map(probe_tool, sorted(candidates)))
    found = []
    for records, capped_tool in batches:
        found.extend(records)
        if capped_tool:
            report['limits'].append('toolchain probe time cap reached for %s (2 seconds)' % capped_tool)
    container = next((t for t in found if t['tool'] in ('docker', 'podman') and t['status'] == 'ok' and t['version']), None)
    result = []
    for name in requested:
        tool, runtime = LANG_TOOLS.get(name, ('', name.lower()))
        if name in ('C', 'C++'):
            tool = next((option for option in ('clang', 'gcc', 'cc') if any(t['tool'] == option and t['source'] == 'PATH' and t['status'] == 'ok' and t['version'] for t in found)),
                        next((option for option in ('clang', 'gcc', 'cc') if any(t['tool'] == option and t['status'] == 'ok' and t['version'] for t in found)), 'clang'))
        requirements = needs(runtime)
        floor = max((padded(numeric(v['version'])) for v in binding(requirements) if numeric(v['version']) and not re.match(r'^\s*<', v['version'])), default=())
        available = [t for t in found if t['tool'] == tool and t['status'] == 'ok' and t['version']]
        on_path = next((t for t in available if t['source'] == 'PATH'), None)
        sufficient = [t for t in available if all(satisfies_requirement(t['version'], r) for r in binding(requirements))]
        nearest = min if tool == 'java' and requirements else max
        best = nearest(sufficient, key=lambda t: (padded(numeric(t['version'])), t['path']), default=None)
        chosen = on_path
        status = 'ok' if (chosen and all(satisfies_requirement(chosen['version'], r) for r in binding(requirements))) or (not chosen and best) else ('too old' if on_path and floor and padded(numeric(on_path['version'])) < floor else 'does not satisfy project constraint' if on_path else 'none found locally')
        if not tool:
            status = 'no allowlisted version probe for this language'
        alternative = best if best and (not on_path or status != 'ok') else None
        if alternative:
            alternative = dict(path=alternative['path'], version=alternative['version'])
        fallback = None
        if not best and container and runtime in DOCKER_IMAGES:
            tag = binding(requirements)[0]['version'] if requirements else 'latest'
            pin = numeric(tag)
            tag = '.'.join(str(n) for n in pin) if pin else 'latest'
            fallback = '%s run --rm -v "$PWD":/app -w /app %s:%s' % (container['tool'], DOCKER_IMAGES[runtime], tag)
        failures = [t['status'] if t['status'] != 'ok' else 'unrecognized output'
                    for t in found if t['tool'] == tool and (t['status'] != 'ok' or not t['version'])]
        if not chosen and not best and failures:
            status = 'no verified version (probe: %s)' % ', '.join(sorted(set(failures)))
        result.append(dict(language=name, tool=tool or runtime, path=chosen['path'] if chosen else None,
                           version=chosen['version'] if chosen else None, required=requirements,
                           source='PATH' if chosen else None,
                           alternative=alternative, fallback=fallback, status=status))
    return result


def short_name(name):
    """org.springframework.boot:spring-boot-starter-web -> spring-boot-starter-web."""
    return name.rpartition(':')[2] if ':' in name else name


def with_count(files):
    return files[0] + (' +%d more' % (len(files) - 1) if len(files) > 1 else '')


def unit_rows(report):
    rows = []
    for unit in report['units'][:UNIT_CAP]:
        managers = []
        for item in unit['managers']:
            lock, text = item['lockfile'], item['manager']
            if lock and unit_dir(lock) == unit['path']:
                text += ' (%s)' % lock.rpartition('/')[2]
            elif lock:
                text += ' (lockfile at repo root)' if '/' not in lock else ' (%s)' % lock
            elif item['ecosystem'] in LOCKS:
                text += ' (no lockfile)'
            managers.append(text)
        seen = collections.OrderedDict()
        for framework in unit['frameworks']:
            text = short_name(framework['name']) + ('' if framework['version'] in ('*', '(import)') else ' ' + framework['version'])
            seen.setdefault(text, None)
        rows.append([unit['path'], ', '.join(unit['languages'][:4]) or '-', ' + '.join(managers) or '(no build file)', some(seen, FRAMEWORK_CAP)])
    widths = [min(46, max(len(clean(r[i])) for r in rows)) for i in range(3)]
    return ['  ' + '  '.join(clean(r[i]).ljust(widths[i]) for i in range(3)) + '  ' + clean(r[3]) for r in rows]


def command_rows(report):
    shown = [u['path'] for u in report['units'][:UNIT_CAP]]
    slots, defaults = collections.OrderedDict(), collections.OrderedDict()
    for cmd in report['commands']:
        if cmd['unit'] not in shown and report['units'] and cmd['unit'] != '.':
            continue
        if cmd['default']:
            defaults.setdefault((cmd['slot'], cmd['command']), []).append(cmd['unit'])
        slots.setdefault((cmd['unit'], cmd['slot']), []).append(cmd)
    rows, printed = [], set()
    for (unit, slot), cmds in slots.items():
        for cmd in cmds[:SLOT_CAP]:
            text = cmd['command'] if len(cmd['command']) <= 240 else cmd['command'][:200] + ' ... (cut; full command in %s)' % cmd['source']
            if cmd['default']:
                # The same default in many units is one fact, not many.
                units = defaults[slot, cmd['command']]
                if (slot, cmd['command']) in printed:
                    continue
                printed.add((slot, cmd['command']))
                rows.append('  %s  %s: %s (default, not defined by the project)' % (some(units, 3), slot, text))
            else:
                files = cmd['source'].split(', ')
                rows.append('  %s  %s: %s (%s)' % (unit, slot, text, with_count(files)))
        if len(cmds) > SLOT_CAP:
            rows.append('  %s  %s: +%d more variants (--json lists all)' % (unit, slot, len(cmds) - SLOT_CAP))
    if len(rows) > COMMAND_CAP:
        rows = rows[:COMMAND_CAP] + ['  +%d more command lines (--json lists all)' % (len(rows) - COMMAND_CAP)]
    return rows


def toolchain_rows(report):
    merged = collections.OrderedDict()
    for tool in report['toolchains']:
        if tool['status'].startswith('no allowlisted'):
            continue
        merged.setdefault(tool['tool'], tool)
    rows = []
    for tool in merged.values():
        text = '  %s  %s' % (tool['tool'], ('%s %s (PATH)' % (tool['path'], tool['version'])) if tool['path'] else 'no verified toolchain on PATH')
        needs = collections.OrderedDict()
        for r in tool['required']:
            needs.setdefault(r['version'], []).append(r['file'])
        if needs:
            text += '  project needs ' + some(['%s (%s)' % (v, with_count(f)) for v, f in needs.items()], 3)
        if tool['status'] != 'ok':
            text += '  -> ' + tool['status']
        if tool['alternative']:
            candidate = tool['alternative']
            text += '  -> use %s %s' % (candidate['path'], candidate['version'])
            if tool['tool'] == 'java':
                text += ' (JAVA_HOME=%s)' % str(Path(candidate['path']).parent.parent)
        if tool['fallback']:
            text += '; container available: ' + tool['fallback']
        rows.append(text)
    return rows


def render(report):
    lines = ['code-mastery stack report: ' + report['root']]
    if report['languages']:
        first, rest = report['languages'][0], report['languages'][1:]
        lines.append('Languages: ' + ', '.join(['%s %s' % (first['name'], plural(first['files'], 'file'))] + ['%s %d' % (l['name'], l['files']) for l in rest]))
    if report['units']:
        lines.append('Units:')
        lines.extend(line.rstrip() for line in unit_rows(report))
        if len(report['units']) > UNIT_CAP:
            lines.append('  +%d more units (cap %d; --json lists all)' % (len(report['units']) - UNIT_CAP, UNIT_CAP))
    if report['versions']:
        merged = collections.OrderedDict()
        for v in report['versions']:
            merged.setdefault((v['name'], v['version']), []).append(v['file'])
        lines.append('Versions pinned: ' + '; '.join('%s %s (%s)' % (n, v, with_count(files)) for (n, v), files in list(merged.items())[:20]) +
                     ('; +%d more (--json lists all)' % (len(merged) - 20) if len(merged) > 20 else ''))
    tools = toolchain_rows(report)
    if tools:
        lines.append('Toolchains here:')
        lines.extend(tools)
    if report['data'] or report['infrastructure']:
        lines.append('Data and infrastructure: ' + '; '.join(', '.join(report[k]) for k in ('data', 'infrastructure') if report[k]))
    if report['architecture_hints']:
        lines.append('Architecture hints: ' + '; '.join(report['architecture_hints'][:8]) +
                     ('; +%d more (--json lists all)' % (len(report['architecture_hints']) - 8) if len(report['architecture_hints']) > 8 else ''))
    if report['surfaces']:
        lines.append('Surfaces: ' + ', '.join(report['surfaces']))
    commands = command_rows(report)
    if commands:
        lines.append('Commands:')
        lines.extend(commands)
    if report['warnings']:
        lines.append('Warnings:')
        grouped = collections.OrderedDict()
        for w in report['warnings']:
            grouped.setdefault((w['rule'], w['message']), []).append(w['path'])
        rows = ['  [%s] %s: %s' % (rule, some(paths, 5), message) for (rule, message), paths in grouped.items()]
        lines.extend(rows[:30])
        if len(rows) > 30:
            lines.append('  +%d more warnings (--json lists all)' % (len(rows) - 30))
    if report['limits']:
        lines.append('Limits:')
        lines.extend('  ' + limit for limit in report['limits'])
    lines.append('Read these references:')
    width = max([len(r['path']) for r in report['references']] or [0])
    lines.extend('  %s  %s' % (ref['path'].ljust(width), ', '.join(ref['reasons'])) for ref in report['references'])
    if not report['references']:
        lines.append('  none')
    if report['references_if_touched']:
        lines.append('  only if you edit that code: ' + '; '.join('%s (%s)' % (r['path'], ', '.join(r['reasons'])) for r in report['references_if_touched']))
    uncovered = ', '.join(report['uncovered_languages']) or 'none'
    lines.append('Not covered by a dedicated reference: ' + uncovered +
                 (' (borrow from the nearest relative; see "Working honestly" in SKILL.md)' if report['uncovered_languages'] else ''))
    return '\n'.join(clean(line) for line in lines)


def positive(value):
    number = int(value)
    if not 1 <= number <= 1000000:
        raise argparse.ArgumentTypeError('must be between 1 and 1000000')
    return number


def depth_arg(value):
    number = int(value)
    if not 0 <= number <= MAX_WALK_DEPTH:
        raise argparse.ArgumentTypeError('depth must be between 0 and %d' % MAX_WALK_DEPTH)
    return number


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0],
                                     epilog='Exit codes: 0 nothing needs action, 1 warnings or a truncated scan, 2 usage or I/O error.')
    parser.add_argument('project_dir', nargs='?', default='.', help='project to inspect (default: current directory)')
    parser.add_argument('--json', action='store_true', help='print one JSON object (schema in the module docstring)')
    parser.add_argument('--depth', type=depth_arg, default=5, help='how deep to look for manifests (default 5); sources are counted deeper')
    parser.add_argument('--max-files', type=positive, default=60000, help='stop after this many files and say so (default 60000)')
    parser.add_argument('--no-toolchains', action='store_true', help='do not look for installed compilers and runtimes')
    parser.add_argument('--self-test', action='store_true', help='run the built-in fixtures and exit')
    args = parser.parse_args(argv)
    if args.self_test:
        return self_test()
    try:
        report = build_report(args.project_dir, args.depth, args.max_files, args.no_toolchains)
    except (OSError, RuntimeError, ValueError):
        # Never emit exception contents; they can contain project file contents.
        print('detect_stack: cannot read project directory: ' + clean(args.project_dir), file=sys.stderr)
        return 2
    truncated = report.pop('_truncated')
    try:
        encoding = getattr(sys.stdout, 'encoding', None) or 'utf-8'
        print(json.dumps(report, ensure_ascii=True, indent=2, sort_keys=True) if args.json else
              render(report).encode(encoding, errors='backslashreplace').decode(encoding))
    except BrokenPipeError:
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return 1
    tool_action = any(t['alternative'] or (t['status'] != 'ok' and
                      not t['status'].startswith('no allowlisted')) for t in report['toolchains'])
    return 1 if report['warnings'] or truncated or tool_action else 0


def self_test():
    """Fixtures exercise complete reports; probes use isolated fake installs."""
    import contextlib
    import io
    passed, failed = 0, []
    def check(name, condition):
        nonlocal passed
        if condition:
            passed += 1
        else:
            failed.append(name)
            print('FAIL: ' + name)
    with tempfile.TemporaryDirectory(prefix='detect-stack-test-') as temp:
        base = Path(temp)
        def fixture(name, files):
            folder = base / name
            folder.mkdir()
            for rel, content in files.items():
                path = folder / rel
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(content, encoding='utf-8')
            return folder
        def report(name, files):
            return build_report(fixture(name, files), no_toolchains=True)
        def frameworks(r):
            return {f['name'] for u in r['units'] for f in u['frameworks']}
        def has_warning(r, rule, fragment=''):
            return any(w['rule'] == rule and fragment in w['message'] for w in r['warnings'])
        def has_command(r, slot, fragment, defined=True):
            return any(c['slot'] == slot and fragment in c['command'] and (not defined or not c['default']) for c in r['commands'])
        mono = report('pnpm', {
            'package.json': '{"private":true,"packageManager":"pnpm@10.0","workspaces":["apps/*"]}',
            'pnpm-lock.yaml': 'lockfileVersion: 9', '.nvmrc': '22',
            'apps/web/package.json': '{"dependencies":{"next":"15.1","react":"19"},"scripts":{"dev":"next dev","test":"vitest","typecheck":"tsc"}}',
            'apps/web/src/index.tsx': 'export const x = 1;',
            'apps/api/package.json': '{"dependencies":{"fastify":"^5.1","prisma":"6.2","zod":"3.24"},"scripts":{"build":"tsc","test:unit":"vitest"}}',
            'apps/api/src/server.ts': 'export const server = 1;',
            'apps/api/prisma/schema.prisma': 'datasource db { provider = "postgresql" }',
            '.github/workflows/ci.yml': 'jobs:\n  test:\n    steps:\n      - run: pnpm run test:unit\n        working-directory: apps/api\n',
        })
        check('pnpm monorepo units/frameworks', len(mono['units']) == 3 and {'next', 'fastify', 'prisma'} <= frameworks(mono))
        check('workspace lock inheritance', all(m['lockfile'] == 'pnpm-lock.yaml' for u in mono['units'] for m in u['managers']))
        check('source counts/typescript', next(l['files'] for l in mono['languages'] if l['name'] == 'TypeScript') == 2)
        check('script prefix', has_command(mono, 'test', 'pnpm run test:unit'))
        check('CI step working directory after run', any(c['unit'] == 'apps/api' and '.github/workflows/ci.yml' in c['source'] and c['slot'] == 'test' for c in mono['commands']))
        check('prisma postgres', 'PostgreSQL' in mono['data'] and 'database' in mono['surfaces'])
        check('monorepo architecture', any('monorepo' in h for h in mono['architecture_hints']))
        fast = report('fastapi', {
            'pyproject.toml': '[project]\nname="demo"\nrequires-python=">=3.12"\ndependencies=["fastapi>=0.115", "sqlalchemy>=2.0", "httpx", "openai"]\n[tool.pytest.ini_options]\ntestpaths=["tests"]\n[tool.ruff]\nline-length=88\n[tool.mypy]\nstrict=true\n',
            'uv.lock': '', 'app/main.py': 'pass',
        })
        check('uv FastAPI', {'fastapi', 'sqlalchemy'} <= frameworks(fast) and fast['units'][0]['managers'][0]['manager'] == 'uv')
        check('pyproject commands', has_command(fast, 'test', 'uv run pytest') and has_command(fast, 'lint', 'uv run ruff'))
        check('llm outbound surfaces', {'llm', 'outbound-http', 'http-api'} <= set(fast['surfaces']))
        dj = report('django', {'requirements.txt': 'Django==5.2.1\ndjangorestframework>=3.15\npsycopg[binary]>=3.2',
                               'manage.py': '', 'config/prod.py': 'DEBUG = True', 'app/apps.py': '', 'other/apps.py': ''})
        check('Django requirements', {'django', 'djangorestframework', 'psycopg'} <= frameworks(dj) and 'PostgreSQL' in dj['data'])
        check('Django conventions/debug', has_command(dj, 'test', 'manage.py test') and has_warning(dj, 'S19', 'debug'))
        laravel = report('laravel', {'composer.json': '{"require":{"php":"^8.3","laravel/framework":"^12.0","livewire/livewire":"^3"},"scripts":{"test":"php artisan test"}}',
                                     'composer.lock': '{}', 'artisan': '', 'app/Controllers/X.php': '<?php',
                                     'app/Models/X.php': '<?php', 'resources/views/x.blade.php': ''})
        check('Laravel', {'laravel/framework', 'livewire/livewire'} <= frameworks(laravel) and has_command(laravel, 'test', 'composer run-script test'))
        rails = report('rails', {'Gemfile': 'ruby "3.3.2"\ngem "rails", "~> 8.0"\ngem "sidekiq", "~> 7"',
                                 'Gemfile.lock': '', 'bin/rails': '', 'test/test.rb': '', 'app/controllers/x.rb': '', 'app/models/x.rb': '', 'app/views/x.erb': ''})
        check('Rails MVC', 'rails' in frameworks(rails) and any('MVC' in h for h in rails['architecture_hints']) and has_command(rails, 'test', 'bin/rails test'))
        go = report('go', {'go.mod': 'module example.org/service\ngo 1.26\ntoolchain go1.27.1\nrequire (\n github.com/gin-gonic/gin v1.10.0\n github.com/jackc/pgx/v5 v5.7.0\n)\n', 'go.sum': '', 'main.go': 'package main'})
        check('Go gin/pgx', {'github.com/gin-gonic/gin', 'github.com/jackc/pgx/v5'} <= frameworks(go) and 'PostgreSQL' in go['data'])
        check('Go toolchain pin', any(v['version'] == '1.27.1' for v in go['versions']) and has_command(go, 'test', 'go test ./...'))
        go_make = report('go-make', {'go.mod': 'module example.org/test\ngo 1.26', 'go.sum': '', 'main.go': '', 'Makefile': 'test:\n\tgo test ./...\n'})
        check('Makefile does not invent C language', go_make['languages'] == [dict(name='Go', files=1)] and has_command(go_make, 'test', 'make test'))
        rust = report('rust', {'Cargo.toml': '[workspace]\nmembers=["api"]\n[workspace.dependencies]\naxum="0.8"\n[workspace.package]\nrust-version="1.85"\nedition="2024"',
                               'Cargo.lock': '', 'api/Cargo.toml': '[package]\nname="api"\nversion="0.1.0"\n[dependencies]\naxum={workspace=true}\nsqlx={version="0.8", features=["postgres"]}', 'api/src/main.rs': ''})
        check('Rust axum workspace', 'axum' in frameworks(rust) and len(rust['units']) == 2 and any('workspace' in h for h in rust['architecture_hints']))
        spring = report('spring', {'pom.xml': '<project xmlns="http://maven.apache.org/POM/4.0.0"><properties><java.version>17</java.version></properties><parent><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-parent</artifactId><version>4.0.1</version></parent><dependencies><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId></dependency></dependencies></project>', 'mvnw': '', 'src/Main.java': ''})
        check('Spring Maven', any('spring-boot' in f for f in frameworks(spring)) and has_command(spring, 'test', './mvnw test') and any(v['name'] == 'java' and v['version'] == '17' for v in spring['versions']))
        ktor = report('ktor', {'build.gradle.kts': 'plugins { kotlin("jvm") version "2.4.0" }\nkotlin { jvmToolchain(21) }\ndependencies { implementation("io.ktor:ktor-server-core:3.3.0") }', 'gradlew': '', 'src/Main.kt': ''})
        check('Ktor Gradle', 'io.ktor:ktor-server-core' in frameworks(ktor) and has_command(ktor, 'test', './gradlew test') and any(v['name'] == 'java' and v['version'] == '21' for v in ktor['versions']))
        cs = report('dotnet', {'Api.csproj': '<Project Sdk="Microsoft.NET.Sdk.Web"><PropertyGroup><TargetFramework>net10.0</TargetFramework></PropertyGroup><ItemGroup><PackageReference Include="Microsoft.EntityFrameworkCore" Version="10.0"/><PackageReference Include="Dapper" Version="2.1"/></ItemGroup></Project>', 'global.json': '{"sdk":{"version":"10.0.100"}}', 'Program.cs': ''})
        check('ASP.NET Core', {'Microsoft.NET.Sdk.Web', 'Microsoft.EntityFrameworkCore', 'Dapper'} <= frameworks(cs) and 'http-api' in cs['surfaces'])
        flutter = report('flutter', {'pubspec.yaml': 'name: demo\nenvironment:\n  sdk: ">=3.8.0 <4.0.0"\n  flutter: ">=3.35"\ndependencies:\n  flutter:\n    sdk: flutter\n  flutter_riverpod: ^3.0\n  dio: ^5.0\n  firebase_auth: ^6.0\n', 'pubspec.lock': '', 'lib/main.dart': ''})
        check('Flutter', {'flutter', 'flutter_riverpod', 'dio', 'firebase_auth'} <= frameworks(flutter) and 'mobile-ui' in flutter['surfaces'] and any(v['name'] == 'dart' and '3.8' in v['version'] for v in flutter['versions']))
        phoenix = report('phoenix', {'mix.exs': 'def project, do: [elixir: "~> 1.18", deps: deps()]\ndefp deps, do: [{:phoenix, "~> 1.8"}, {:ecto_sql, "~> 3.13"}, {:oban, "~> 2.19"}]\ndefp aliases, do: ["test.integration": ["test --only integration"]]', 'mix.lock': '', 'lib/app.ex': ''})
        check('Phoenix', {'phoenix', 'ecto_sql', 'oban'} <= frameworks(phoenix) and has_command(phoenix, 'test', 'mix test.integration'))
        swift = report('swift', {'Package.swift': '// swift-tools-version: 6.0\nlet package = Package(dependencies: [.package(url: "https://github.com/vapor/vapor.git", from: "4.115.0")])', 'Package.resolved': '', 'Sources/main.swift': 'import SwiftUI\nimport Vapor'})
        check('Swift Vapor/imports', {'vapor', 'SwiftUI'} <= frameworks(swift) and 'mobile-ui' in swift['surfaces'])
        cpp = report('cpp', {'CMakeLists.txt': 'cmake_minimum_required(VERSION 3.20)\nproject(Demo)\nfind_package(Boost 1.83 REQUIRED)\nfind_package(OpenSSL REQUIRED)\nfind_package(CURL REQUIRED)', 'src/main.cpp': ''})
        check('CMake C++', {'Boost', 'OpenSSL', 'CURL'} <= frameworks(cpp) and any(m['manager'] == 'cmake' for m in cpp['units'][0]['managers']))
        shell = report('shell', {'entry.sh': '#!/bin/sh\nprintf ok\n'})
        check('shell-only', shell['languages'] == [dict(name='Shell', files=1)] and has_warning(shell, 'verification gap'))
        empty = report('empty', {})
        check('empty', not empty['languages'] and has_warning(empty, 'verification gap') and render(empty).endswith('Not covered by a dedicated reference: none'))
        with contextlib.redirect_stderr(io.StringIO()) as stderr:
            check('missing root exit 2', main([str(base / 'missing'), '--no-toolchains']) == 2 and len(stderr.getvalue().splitlines()) == 1)
        broken = report('broken', {'package.json': '{invalid'})
        check('broken JSON warning', has_warning(broken, 'parse', 'invalid JSON'))
        malformed = report('malformed', {'package.json': '{"scripts":[],"dependencies":false,"engines":null}', 'Cargo.toml': '[package]\nname = [', 'Api.csproj': '<Project>'})
        check('malformed TOML/XML', sum(w['rule'] == 'parse' for w in malformed['warnings']) >= 2)
        hexagonal = report('hex', {'domain/x.py': '', 'application/x.py': '', 'infrastructure/x.py': ''})
        check('hexagonal layout', any('Hexagonal' in h for h in hexagonal['architecture_hints']))
        layered = report('layers', {'routes/x.py': '', 'services/x.py': '', 'repositories/x.py': ''})
        check('layered layout', any('layered' in h for h in layered['architecture_hints']))
        django_shape = report('django-shape', {'app/models.py': '', 'app/views.py': '', 'app/urls.py': ''})
        check('Django MVC layout', any('Django apps' in h for h in django_shape['architecture_hints']))
        ruby_tasks = report('ruby-tasks', {'Gemfile': 'source "https://rubygems.org"\ngemspec', 'Rakefile': 'Rake::TestTask.new(:test) do |t|\nend\ntask lint: [] do\nend'})
        check('Rake defined tasks', has_command(ruby_tasks, 'test', 'bundle exec rake test') and has_command(ruby_tasks, 'lint', 'bundle exec rake lint'))
        black = report('black', {'pyproject.toml': '[tool.black]\nline-length=99', 'app.py': ''})
        check('black tool config', has_command(black, 'format', 'python3 -m black --check .'))
        slices = report('slices', {'modules/a/handler.py': '', 'modules/a/data.py': '', 'modules/b/handler.py': '', 'modules/b/data.py': ''})
        check('vertical/modular layout', any('vertical slices' in h for h in slices['architecture_hints']) and any('modular monolith' in h for h in slices['architecture_hints']))
        old = report('old', {'package.json': '{"dependencies":{"ms":"^2"}}', '.nvmrc': '18.19.0'})
        check('missing lock warning', has_warning(old, 'S17', 'package.json without a lockfile'))
        check('EOL warning', has_warning(old, 'S17', 'below the oldest supported line as of 2026-12'))
        check('version floors conservative Java', not below_line('17', OLDEST_SUPPORTED['java']) and not below_line('<3.10', '3.11'))
        java8 = report('java8', {'pom.xml': '<project><properties><java.version>1.8</java.version></properties></project>'})
        check('Java 1.8 normalized, still supported', any(v['name'] == 'java' and v['version'] == '8' for v in java8['versions']) and not has_warning(java8, 'S17', 'oldest supported'))
        check('toolchain upper bound respected', satisfies_requirement('22.1.0', dict(version='>=22 <24', file='package.json')) and not satisfies_requirement('24.1.0', dict(version='>=22 <24', file='package.json')))
        check('toolchain exact version manager pin', satisfies_requirement('3.3.9', dict(version='3.3', file='.ruby-version')) and not satisfies_requirement('3.4.0', dict(version='3.3', file='.ruby-version')))
        config = report('configs', {'.tool-versions': 'nodejs 24\npython 3.13', 'mise.toml': '[tools]\nruby="3.3"', 'rust-toolchain.toml': '[toolchain]\nchannel="1.85"', 'Dockerfile': 'FROM node:18-alpine\nCMD ["node"]', '.env': 'SECRET=do-not-show', '.env.production': 'TOKEN=also-not-shown', '.gitignore': '.env\n', 'docker-compose.yml': 'services:\n  cache:\n    image: redis:7\n  db:\n    image: postgres:17', 'k8s/deploy.yaml': 'apiVersion: apps/v1\nkind: Deployment', 'infra/main.tf': '', '.github/workflows/ci.yml': 'jobs:\n  tests:\n    steps:\n      - run: python3 -m unittest discover\n', 'app.py': ''})
        check('infra/data', {'PostgreSQL', 'Redis'} <= set(config['data']) and {'Dockerfile', 'Kubernetes', 'Terraform', 'GitHub Actions'} <= set(config['infrastructure']))
        check('env values not emitted', 'do-not-show' not in json.dumps(config) and not any(w['path'] == '.env' for w in config['warnings']) and any(w['path'] == '.env.production' for w in config['warnings']))
        check('Docker USER warning', has_warning(config, 'S19', 'USER'))
        check('CI test command', has_command(config, 'test', 'unittest discover'))
        pins = {v['name'] for v in config['versions']}
        check('version manager pins', {'node', 'python', 'ruby', 'rust'} <= pins)
        check('exact reference paths/cap', len(config['references']) <= 8 and all(r['path'].endswith('.md') and r['path'].startswith('references/') for r in config['references']))
        unknown = report('unknown', {'x.lua': '', 'x.scala': '', 'x.zig': '', 'x.sql': ''})
        check('uncovered languages/SQL routing', set(unknown['uncovered_languages']) == {'Lua', 'Scala', 'Zig'} and any(r['path'] == 'references/data-access.md' for r in unknown['references']))
        fallback = tolerant_toml('[project]\nname="example"\ndependencies=[\n "fastapi>=0.115",\n "httpx",\n]\n[dependencies]\naxum = { version = "0.8", features = ["json"] }')
        check('TOML fallback arrays/inline', fallback['project']['dependencies'] == ['fastapi>=0.115', 'httpx'] and fallback['dependencies']['axum']['version'] == '0.8')
        global tomllib
        saved, tomllib = tomllib, None
        try:
            alt = report('fallback-end-to-end', {'pyproject.toml': '[project]\nrequires-python=">=3.12"\ndependencies=["fastapi>=0.115"]\n', 'uv.lock': ''})
            check('TOML fallback report', 'fastapi' in frameworks(alt))
        finally:
            tomllib = saved
        bounded = fixture('bounded', {'a.py': '', 'deep/nested/x.py': '', 'node_modules/x.js': '', 'vendor/y.php': '', 'evals/heldout.py': ''})
        (bounded / 'loop').symlink_to(bounded, target_is_directory=True)
        (bounded / 'external.py').symlink_to(base / 'outside.py')
        (base / 'outside.py').write_text('pass')
        cap = build_report(bounded, depth=0, max_files=1, no_toolchains=True)
        check('file/depth cap', any('cap' in limit for limit in cap['limits']))
        normal = build_report(bounded, no_toolchains=True)
        check('vendored/symlink skip', next(l['files'] for l in normal['languages'] if l['name'] == 'Python') == 3 and len(normal['languages']) == 1 and any('symlink' in limit for limit in normal['limits']))
        huge = fixture('huge', {'package.json': ' ' * (MAX_FILE_BYTES + 1), 'app.py': 'pass'})
        check('large file cap', any('larger than' in limit for limit in build_report(huge, no_toolchains=True)['limits']))
        invalid = fixture('binary', {})
        (invalid / 'package.json').write_bytes(b'\0\xff')
        (invalid / 'app.py').write_bytes(b'\xff')
        check('binary/invalid utf8', has_warning(build_report(invalid, no_toolchains=True), 'parse', 'binary'))
        if hasattr(os, 'mkfifo'):
            fifo = fixture('fifo', {'x.py': ''})
            os.mkfifo(str(fifo / 'package.json'))
            (fifo / '.git').mkdir()
            os.mkfifo(str(fifo / '.git/index'))
            check('FIFO input cannot hang', has_warning(build_report(fifo, no_toolchains=True), 'I/O', 'regular git index'))
        unreadable = fixture('unreadable', {'package.json': '{}'})
        (unreadable / 'package.json').chmod(0)
        try:
            check('unreadable file warning', has_warning(build_report(unreadable, no_toolchains=True), 'I/O', 'unreadable'))
            with contextlib.redirect_stdout(io.StringIO()):
                unreadable_status = main([str(unreadable), '--no-toolchains'])
        finally:
            (unreadable / 'package.json').chmod(0o600)
        check('unreadable project file is a finding, not a usage error', unreadable_status == 1)
        before = {str(p.relative_to(bounded)): p.stat().st_mtime_ns for p in bounded.rglob('*') if not p.is_symlink()}
        build_report(bounded, no_toolchains=True)
        after = {str(p.relative_to(bounded)): p.stat().st_mtime_ns for p in bounded.rglob('*') if not p.is_symlink()}
        check('project not modified', before == after)
        many = report('many', {'unit%02d/package.json' % n: '{}' for n in range(18)})
        unit_lines = render(many).split('Units:\n', 1)[1].split('Commands:', 1)[0]
        check('unit listing cap explicit', len(many['units']) == 18 and any('3 units not shown' in l for l in many['limits']) and len(re.findall(r'^  unit\d+  ', unit_lines, re.M)) == 15)
        # Actual v2 tracked index entry, including an ignored .env file.
        git = fixture('gitindex', {'.env': 'PRIVATE=hidden', '.gitignore': '.env', 'x.py': ''})
        (git / '.git').mkdir()
        entry = bytearray(62)
        entry[60:62] = struct.pack('!H', 4)
        entry.extend(b'.env\0')
        entry.extend(b'\0' * ((-len(entry)) % 8))
        (git / '.git/index').write_bytes(b'DIRC' + struct.pack('!II', 2, 1) + entry + b'\0' * 20)
        check('tracked ignored env', has_warning(build_report(git, no_toolchains=True), 'S11', 'tracked by git'))
        tool_project = fixture('tool-project', {'package.json': '{}', '.nvmrc': '22', 'x.js': ''})
        def stub(folder, name, output, hang=False):
            folder.mkdir(parents=True, exist_ok=True)
            executable = folder / name
            executable.write_text('#!' + sys.executable + '\n' + ('import time\ntime.sleep(30)\n' if hang else 'print(' + repr(output) + ')\n'))
            executable.chmod(0o755)
            return executable
        path_bin = base / 'path-bin'
        keg_bin = base / 'opt/node@22/bin'
        stub(path_bin, 'node', 'v22.1.0')
        def fixture_runner(exe, flags, timeout=5):
            return _bounded_version(exe, flags, timeout)
        def tool_report(path, roots, run=fixture_runner):
            return build_report(tool_project, probe_path=str(path), candidate_roots=roots, runner=run)['toolchains'][0]
        t = tool_report(path_bin, [])
        check('tool PATH sufficient', t['version'] == '22.1.0' and t['status'] == 'ok')
        stub(path_bin, 'node', 'v18.19.0')
        stub(keg_bin, 'node', 'v22.2.0')
        t = tool_report(path_bin, [base / 'opt'])
        check('old PATH/new keg', t['status'] == 'too old' and (t['alternative'] or {}).get('version') == '22.2.0')
        missing = base / 'missing-bin'
        t = tool_report(missing, [base / 'opt'])
        check('missing PATH/new keg', (t['alternative'] or {}).get('version') == '22.2.0')
        stub(missing, 'docker', 'Docker version 28.0.0, build abc')
        t = tool_report(missing, [])
        check('missing tool/docker fallback', t['path'] is None and 'node:22' in t['fallback'])
        t = tool_report(base / 'nothing', [])
        check('missing tool/no docker', t['path'] is None and t['fallback'] is None and 'none found locally' in t['status'])
        evil = stub(tool_project / 'bin', 'node', 'v99.0.0')
        called = []
        def record_runner(exe, flags, timeout=5):
            called.append(exe)
            return fixture_runner(exe, flags, timeout)
        t = tool_report(tool_project / 'bin', [], record_runner)
        check('project PATH never executed', str(evil) not in called and t['path'] is None)
        link_bin = base / 'linked-bin'
        link_bin.mkdir()
        (link_bin / 'node').symlink_to(evil)
        t = tool_report(str(link_bin) + os.pathsep + str(keg_bin), [], record_runner)
        check('PATH symlink into project rejected', str(link_bin / 'node') not in called and t['version'] == '22.2.0')
        stub(base / 'hang-bin', 'node', '', hang=True)
        def quick_runner(exe, flags, timeout=5):
            return fixture_runner(exe, flags, min(timeout, .15))
        start = time.monotonic()
        t = tool_report(base / 'hang-bin', [], quick_runner)
        check('hanging probe timeout', time.monotonic() - start < 3 and 'timeout' in t['status'])
        check('failed probe does not assert absence', 'none found locally' not in t['status'])
        unknown_probe = tool_report(path_bin, [], lambda *args, **kwargs: dict(status='ok', output='unknown version'))
        check('unrecognized version is explicitly unknown', 'unrecognized output' in unknown_probe['status'])
        check('allowlist executable', run_version('/bin/sh', ['-c', 'echo unsafe'])['status'] == 'rejected')
        # End-to-end CLI serialization and status without shell invocation.
        output, error = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(error):
            status = main([str(tool_project), '--json', '--no-toolchains'])
        serialized = json.loads(output.getvalue())
        check('CLI JSON schema/exit 1', status == 1 and serialized['root'] == str(tool_project.resolve()) and serialized['toolchains'] == [])
        clean_project = fixture('clean', {'Cargo.toml': '[package]\nname="demo"\nversion="0.1.0"', 'Cargo.lock': '', 'src/lib.rs': ''})
        with contextlib.redirect_stdout(io.StringIO()):
            check('CLI success exit 0', main([str(clean_project), '--no-toolchains']) == 0)
        # Independent break-suite regressions. Keep all scratch material here.
        for filename in ('package.json', 'Cargo.toml', 'Api.csproj'):
            blank = report('blank-' + filename, {filename: ''})
            check('empty manifest ' + filename, has_warning(blank, 'parse', 'empty'))
        yaml_bad = report('yaml-bad', {'pubspec.yaml': 'name: [unfinished\ndependencies:\n  dio: [\n'})
        check('broken YAML warns before inferring dependencies', has_warning(yaml_bad, 'parse') and not frameworks(yaml_bad))
        directory_manifest = fixture('directory-manifest', {})
        (directory_manifest / 'package.json').mkdir()
        check('directory manifest warning', has_warning(build_report(directory_manifest, no_toolchains=True), 'parse', 'directory'))
        alias = report('cargo-alias', {'Cargo.toml': '[package]\nname="app"\nversion="1.0"\n[dependencies.web]\npackage="axum"\nversion="0.8"'})
        check('renamed Cargo dependency', 'axum' in frameworks(alias))
        check('ordinary Cargo package is not a workspace', not alias['architecture_hints'])
        case = report('python-case', {'Pipfile': '[packages]\nDjango="==5.2"'})
        check('Python dependency case normalization', 'django' in frameworks(case))
        fake_data = report('package-name-not-dep', {'package.json': '{"name":"redis-manager","dependencies":{"axios":"^1"}}'})
        check('package name is not Redis evidence', not fake_data['data'] and 'cache' not in fake_data['surfaces'])
        wrong_lock = report('wrong-lock', {'package.json': '{"packageManager":"pnpm@10"}', 'package-lock.json': '{}'})
        check('packageManager outranks stale foreign lockfile', wrong_lock['units'][0]['managers'][0] == dict(ecosystem='node', manager='pnpm', lockfile=None))
        inherited = report('inherited-manager', {'package.json': '{"packageManager":"pnpm@10","workspaces":["apps/*"]}', 'apps/a/package.json': '{"scripts":{"test":"vitest"}}'})
        check('workspace packageManager without lock', any(c['unit'] == 'apps/a' and c['command'] == 'pnpm test' for c in inherited['commands']))
        for manager, config, command in [('uv', '[tool.uv]', 'uv sync'), ('pdm', '[tool.pdm]', 'pdm install')]:
            unlocked = report('unlocked-' + manager, {'pyproject.toml': config})
            check('unlocked ' + manager + ' install', has_command(unlocked, 'install', command, False) and not has_command(unlocked, 'install', '--locked', False))
        check('Pipenv without lock can install', has_command(case, 'install', 'pipenv install', False))
        classic = report('yarn-classic', {'package.json': '{"packageManager":"yarn@1.22.22"}', 'yarn.lock': '# yarn lockfile v1'})
        modern = report('yarn-modern', {'package.json': '{"packageManager":"yarn@4.0"}', 'yarn.lock': '__metadata:'})
        check('Yarn classic install flag', has_command(classic, 'install', '--frozen-lockfile', False))
        check('Yarn modern audit command', has_command(modern, 'audit', 'yarn npm audit', False))
        quoted = tolerant_toml('[project]\ndependencies=["fastapi>=0.115", "httpx"] # comment\nurl="https://example.org/#anchor"')
        check('fallback TOML comments and URL fragments', quoted['project']['dependencies'] == ['fastapi>=0.115', 'httpx'] and quoted['project']['url'].endswith('#anchor'))
        ci = report('ci-defaults', {'package.json': '{"scripts":{"lint":"eslint ."}}', 'apps/a/package.json': '{"scripts":{"test":"node --test"}}', '.github/workflows/ci.yml': 'defaults:\n  run:\n    working-directory: apps/a\njobs:\n  tests:\n    steps:\n      - run: npm test\n      - run: echo "npm test"\n      - run: npm run lint\n        working-directory: .\n'})
        check('CI workflow default cwd', any('ci.yml' in c['source'] and c['unit'] == 'apps/a' and c['command'] == 'npm test' for c in ci['commands']))
        check('CI step cwd overrides workflow default', any('ci.yml' in c['source'] and c['unit'] == '.' and c['slot'] == 'lint' for c in ci['commands']))
        check('CI echo is not a test command', not any(c['command'].startswith('echo') for c in ci['commands']))
        quoted_ci = report('ci-quoted', {'package.json': '{"scripts":{"test":"node --test"}}', '.gitlab-ci.yml': 'test:\n  script:\n  - npm test\n  - echo "npm test"\n'})
        check('GitLab indentless script list', has_command(quoted_ci, 'test', 'npm test'))
        check('CI exact shell quotes retained', yaml_scalar('echo "npm test"') == 'echo "npm test"')
        check('CI multiline commands classified', ci_slots('npm test\nnpm run lint') == {'test', 'lint'})
        check('CI package arguments are not commands', ci_slots('pip install pytest') == set())
        multi_docker = report('docker-final', {'Dockerfile': 'FROM alpine AS build\nUSER nobody\nFROM alpine\n'})
        root_docker = report('docker-root', {'Dockerfile': 'FROM alpine\nUSER 0:0\n'})
        inherited_docker = report('docker-inherit', {'Dockerfile': 'FROM alpine AS build\nUSER nobody\nFROM build\n'})
        check('final Docker stage needs USER evidence', has_warning(multi_docker, 'S19', 'final'))
        check('explicit Docker root warns', has_warning(root_docker, 'S19', 'root'))
        check('Docker stage inherits known user', not has_warning(inherited_docker, 'S19'))
        for version, requirement, expected in [('22.1', '^20', False), ('3.13.1', '>=3.12', True), ('2.6.10', '~> 3.3', False), ('3.13.1', '~=3.12', True), ('22.1', '20', False), ('22.1', '20.x', False)]:
            check('version constraint ' + requirement, satisfies_requirement(version, dict(version=requirement, file='package.json')) == expected)
        check('Java probe 1.8 normalization', version_from_output('java', 'java version "1.8.0_482"') == '8.0_482' and not satisfies_requirement('8.0_482', dict(version='17', file='pom.xml')))
        check('untrusted external PATH wrapper rejected', run_version(str(path_bin / 'node'), ['--version'])['status'] == 'rejected')
        keg_link = base / 'linked-opt/node/bin'
        keg_link.mkdir(parents=True)
        (keg_link / 'node').symlink_to(evil)
        called.clear()
        t = tool_report(base / 'nothing', [base / 'linked-opt'], record_runner)
        check('keg symlink into project rejected', not called and t['path'] is None)
        noisy = stub(base / 'noisy-bin', 'node', '')
        noisy.write_text('#!' + sys.executable + '\nprint("x" * 1000000)\n')
        check('megabyte version output bounded', _bounded_version(noisy, ['--version'], 2)['status'] == 'output cap')
        # A too-new PATH is as actionable as a too-old PATH.
        (tool_project / '.nvmrc').write_text('^20')
        stub(path_bin, 'node', 'v22.1.0')
        stub(keg_bin, 'node', 'v20.9.0')
        t = tool_report(path_bin, [base / 'opt'])
        check('too-new tool suggests compatible install', t['status'] == 'does not satisfy project constraint' and t['alternative']['version'] == '20.9.0')
        hostile = fixture('hostile-names', {'file with spaces.py': '', 'prod\nbreak.py': 'DEBUG=True', 'deep/a/b/c/d/e/x.py': ''})
        raw_name = os.fsencode(str(hostile)) + b'/nonutf-\xff.py'
        try:
            with open(raw_name, 'wb') as handle:
                handle.write(b'\x00binary')
        except OSError:
            # APFS rejects undecodable names. Exercise the same surrogateescape
            # representation returned by scandir on byte-oriented filesystems.
            surrogate_scan = Scanner(hostile)
            surrogate_scan.files['nonutf-\udcff.py'] = None
            surrogate_scan.read('nonutf-\udcff.py')
            check('undecodable filename I/O display', '\\udcff' in clean(surrogate_scan.warnings[0]['path']))
        check('hostile filenames render safely', '\\u000a' in render(build_report(hostile, no_toolchains=True)))
        check('hostile filename JSON encodes', bool(json.dumps(build_report(hostile, no_toolchains=True), ensure_ascii=True)))
        huge50 = fixture('huge50', {})
        with (huge50 / 'package.json').open('wb') as handle:
            handle.truncate(50 * 1024 * 1024)
        check('50 MB manifest skipped', any('larger than' in l for l in build_report(huge50, no_toolchains=True)['limits']))
        many_files = fixture('30000-files', {})
        for index in range(30000):
            (many_files / ('%05d.py' % index)).touch()
        started = time.monotonic()
        capped = build_report(many_files, max_files=20000, no_toolchains=True)
        check('30000 files capped explicitly', capped['languages'] == [dict(name='Python', files=20000)] and any('file cap' in l for l in capped['limits']))
        check('large tree scan under 5 seconds', time.monotonic() - started < 5)
        blocked_dir = fixture('blocked-directory', {'private/file.py': ''})
        (blocked_dir / 'private').chmod(0)
        try:
            check('unreadable directory warned', has_warning(build_report(blocked_dir, no_toolchains=True), 'I/O', 'directory'))
        finally:
            (blocked_dir / 'private').chmod(0o700)
        with contextlib.redirect_stderr(io.StringIO()):
            check('file instead of directory exits 2', main([str(huge50 / 'package.json'), '--no-toolchains']) == 2)
        old_cwd = os.getcwd()
        try:
            os.chdir(str(clean_project))
            variants = []
            for path in ('.', './', str(clean_project) + '/'):
                output = io.StringIO()
                with contextlib.redirect_stdout(output):
                    check('CLI path variant ' + path, main([path, '--json', '--no-toolchains']) == 0)
                variants.append(json.loads(output.getvalue()))
            check('relative/dot/trailing slash agree', variants[0] == variants[1] == variants[2])
        finally:
            os.chdir(old_cwd)
        ignore_anchors = report('ignore-anchors', {'.gitignore': '/.env\n', 'sub/.env': 'PRIVATE=hidden'})
        ignore_directories = report('ignore-directories', {'.gitignore': '.env/\n', '.env': 'PRIVATE=hidden'})
        ignore_recursive = report('ignore-recursive', {'.gitignore': '**/.env\n', 'sub/deep/.env': 'PRIVATE=hidden'})
        check('anchored gitignore does not hide nested env', has_warning(ignore_anchors, 'S11'))
        check('directory gitignore does not hide env file', has_warning(ignore_directories, 'S11'))
        check('recursive gitignore covers nested env', not has_warning(ignore_recursive, 'S11'))
        # Many independent units must not rescan every other unit's files.
        many_units = fixture('many-units', {'units/%03d/Cargo.toml' % n: '[package]\nname="demo"\nversion="1.0"' for n in range(200)})
        started = time.monotonic()
        r = build_report(many_units, no_toolchains=True)
        check('many-unit architecture work stays local', len(r['units']) == 200 and not r['architecture_hints'] and time.monotonic() - started < 5)
        check('version preamble does not replace PHP version', version_from_output('php', 'Warning: extension for 7.4 missing\nPHP 8.3.26 (cli)') == '8.3.26')
        check('version preamble does not replace SDK version', version_from_output('dotnet', 'Welcome to SDK 8.0\n10.0.100\n') == '10.0.100')
        rust_fake_data = report('rust-name-not-dep', {'Cargo.toml': '[package]\nname="redis-manager"\nversion="1.0"'})
        check('Cargo package name is not Redis evidence', not rust_fake_data['data'])
        own_framework = report('own-framework', {'package.json': '{"name":"fastify","version":"5.1"}'})
        check('known framework package identifies itself', 'fastify' in frameworks(own_framework))
        build_containers = report('build-containers', {'package.json': '{}', 'tools/Dockerfile': 'FROM alpine', 'compiler/Dockerfile': 'FROM alpine'})
        check('build containers do not imply microservices', not any('microservices' in h for h in build_containers['architecture_hints']))
        services = report('service-containers', {'services/a/package.json': '{}', 'services/a/Dockerfile': 'FROM alpine', 'services/b/package.json': '{}', 'services/b/Dockerfile': 'FROM alpine'})
        check('service containers give concrete microservice evidence', any('services/a/Dockerfile' in h and 'services/b/Dockerfile' in h for h in services['architecture_hints']))
        type_check = report('check-is-not-test', {'package.json': '{"scripts":{"check":"tsc --noEmit"}}'})
        check('check alias reflects its actual typecheck command', has_command(type_check, 'typecheck', 'npm run check') and not has_command(type_check, 'test', 'npm run check'))
        placeholder = report('placeholder-test', {'package.json': json.dumps({'scripts': {'test': 'echo "Error: no test specified" && exit 1'}})})
        check('npm placeholder test has verification gap', has_warning(placeholder, 'verification gap', 'placeholder'))
        env_probe = stub(base / 'env-probe', 'node', '')
        env_probe.write_text('#!' + sys.executable + '\nimport os\nprint(os.environ.get("GOTOOLCHAIN"))\nprint(os.environ.get("JAVA_OPTS", "clean"))\nprint(os.environ.get("PHPRC", "clean"))\nprint(os.environ.get("DOTNET_ROOT", "clean"))\n')
        saved_env = {key: os.environ.get(key) for key in ('JAVA_OPTS', 'PHPRC', 'DOTNET_ROOT')}
        try:
            os.environ.update(JAVA_OPTS='project-config', PHPRC='project-config', DOTNET_ROOT='project-config')
            check('probe cannot load project configuration from environment', _bounded_version(env_probe, [], 2)['output'].splitlines() == ['local', 'clean', 'clean', 'clean'])
        finally:
            for key, value in saved_env.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value
        aliases = report('many-scripts', {'package.json': json.dumps({'scripts': {'test:%05d' % n: 'node test.js' for n in range(5000)}})})
        check('large script inventory remains unique', sum(c['slot'] == 'test' for c in aliases['commands']) == 5000)
        clean_node = fixture('clean-node', {'package.json': '{"scripts":{"test":"node test.js"}}', 'package-lock.json': '{}'})
        global default_candidate_roots
        saved_roots, saved_path = default_candidate_roots, os.environ.get('PATH')
        default_candidate_roots = lambda: []
        os.environ['PATH'] = str(base / 'nothing')
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                check('missing toolchain is actionable exit 1', main([str(clean_node), '--json']) == 1)
                check('no toolchain probes requested exits 0', main([str(clean_node), '--no-toolchains']) == 0)
        finally:
            default_candidate_roots = saved_roots
            if saved_path is None:
                os.environ.pop('PATH', None)
            else:
                os.environ['PATH'] = saved_path
        # Regressions: one fixture for each defect found while breaking this tool.
        def units(r):
            return {u['path']: u for u in r['units']}
        def commands(r, unit='.', slot=None):
            return [c['command'] for c in r['commands'] if c['unit'] == unit and slot in (None, c['slot'])]
        def versions(r):
            return {(v['name'], v['version']) for v in r['versions']}
        def languages(r):
            return {l['name']: l['files'] for l in r['languages']}
        package = 'src/main/java/com/example/shop/orders/internal/api/v1/web/OrderController.java'
        deep = report('deep-java', {'crm/pom.xml': '<project/>', 'crm/' + package: 'class OrderController {}', 'x.sql': ''})
        check('sources counted below the manifest depth', languages(deep) == {'Java': 1, 'SQL': 1} and 'Java 1 file, SQL 1' in render(deep))
        check('depth limits manifests only and says so', any('raise --depth' in l for l in report('deep-manifest', {'a/b/c/d/e/f/package.json': '{}'})['limits']))
        ts_only = report('ts-only', {'package.json': '{"dependencies":{"fastify":"^5.1"}}', 'src/a.ts': ''})
        check('no zero-file language', languages(ts_only) == {'TypeScript': 1} and 'JavaScript 0' not in render(ts_only) and
              [r['path'] for r in ts_only['references']][0].endswith('javascript-typescript.md'))
        check('placeholder for no build file', '.  C#  (no build file)' in render(report('no-build', {'A.cs': ''})))
        tree = fixture('worktrees', {'package.json': '{}', 'a.ts': '', 'wt/x/package.json': '{}', 'wt/x/a.ts': '', '.claude/y/a.ts': '',
                                     '.gitignore': 'out-data/\n', 'out-data/a.ts': '', 'evals/a.ts': ''})
        (tree / 'wt/x/.git').write_text('gitdir: ' + str(tree) + '/.git/worktrees/x\n')
        r = build_report(tree, no_toolchains=True)
        check('worktrees, hidden and ignored directories are not project code', languages(r) == {'TypeScript': 2} and len(r['units']) == 1 and
              all(any(word in l for l in r['limits']) for word in ('git worktree', 'hidden', 'git-ignored')))
        names = report('names-are-exact', {'package.json': '{"dependencies":{"vector-tools":"1","quartz-ui":"1","reaction":"1","selector":"1"}}', 'author/product.js': ''})
        check('package names match exactly', not names['surfaces'] and not names['data'])
        repo = fixture('repo', {'.gitignore': '*.env\n.env\n', 'app/x.py': '', 'app/.env': 'KEY=hidden', 'app/.env.local': 'KEY=hidden'})
        (repo / '.git').mkdir()
        def index_bytes(version, paths):
            body, previous = b'', b''
            for path in paths:
                raw = path.encode()
                record = bytearray(62)
                record[60:62] = struct.pack('!H', len(raw))
                if version == 4:
                    record += bytes([len(previous)]) + raw + b'\0'
                    previous = raw
                else:
                    record += raw + b'\0' * (8 - (62 + len(raw)) % 8)
                body += bytes(record)
            return b'DIRC' + struct.pack('!II', version, len(paths)) + body + b'\0' * 20
        for index_version in (2, 4):
            (repo / '.git/index').write_bytes(index_bytes(index_version, ['app/.env', 'app/x.py']))
            r = build_report(repo / 'app', no_toolchains=True)
            check('subdirectory of a repository, index v%d' % index_version,
                  {(w['path'], 'tracked' in w['message']) for w in r['warnings'] if w['rule'] == 'S11'} == {('.env', True), ('.env.local', False)})
        linked = fixture('linked-worktree', {'x.py': '', '.env': 'KEY=hidden'})
        (repo / '.git/worktrees/w').mkdir(parents=True)
        (repo / '.git/worktrees/w/index').write_bytes(index_bytes(2, ['.env']))
        (linked / '.git').write_text('gitdir: ' + str(repo) + '/.git/worktrees/w\n')
        r = build_report(linked, no_toolchains=True)
        check('worktree root reads its own index', has_warning(r, 'S11', 'tracked') and not has_warning(r, 'I/O'))
        both = report('two-ecosystems', {'package.json': '{"dependencies":{"vue":"2"},"scripts":{"test":"node --test"}}', 'package-lock.json': '{}',
                                         'composer.json': '{"require":{"php":"^8.3","laravel/framework":"5.8.*"}}', 'composer.lock': '{}', 'artisan': '', 'phpunit.xml': ''})
        check('each ecosystem keeps its install default', {'npm ci', 'composer install'} <= set(commands(both, slot='install')))
        check('no artisan test before Laravel 7', not any('artisan test' in c for c in commands(both)) and 'vendor/bin/phpunit' in commands(both, slot='test'))
        make = report('make-variables', {'Makefile': 'TEST_URL ?= http://localhost:1\nBUILD_DIR := out\ncheck-env:\n\ttrue\ntest: check-env\n\ttrue\n', 'a.c': ''})
        check('Makefile variables are not targets', commands(make, slot='test') == ['make test'] and not any('URL' in c or 'DIR' in c for c in commands(make)))
        started = time.monotonic()
        task_targets(('word ' * 4000 + '\n') * 20, 'make')
        check('Makefile parsing is linear', time.monotonic() - started < 1)
        down = report('script-names', {'package.json': '{"scripts":{"dev:docker:down":"docker compose down","dev":"node a.js"}}'})
        check('a teardown script is not a run command', commands(down, slot='run / dev') == ['npm run dev'])
        mix = report('mix-options', {'mix.exs': 'defmodule A do\n def project, do: [elixir: "~> 1.18", test_coverage: [tool: X], aliases: aliases()]\n defp aliases, do: [lint: ["credo"]]\nend', 'lib/a.ex': ''})
        check('mix project options are not aliases', commands(mix, slot='lint') == ['mix lint'] and not any('test_coverage' in c for c in commands(mix)))
        steps = report('ci-lines', {'package.json': '{"scripts":{"test":"node --test"}}', 'svc/go.mod': 'module x\ngo 1.26', 'svc/a.go': '', '.github/workflows/ci.yml':
            'jobs:\n  a:\n    steps:\n      - run: |\n          npm run missing-lint\n          pip install ruff\n          cd svc\n          go test \\\n            -race ./...\n      - run: npm test -- ${{ matrix.x }}\n'})
        check('CI lines are split, joined and follow cd', commands(steps, 'svc', 'test') and any(c.startswith('go test') and '-race' in c for c in commands(steps, 'svc', 'test')))
        check('CI scripts that do not exist are dropped, with a note', not any('missing' in c or 'ruff' in c or '${{' in c for c in commands(steps)) and any('CI command' in l for l in steps['limits']))
        nested = report('nested-repository', {'a/package.json': '{"scripts":{"test":"x"}}', 'a/.gitlab-ci.yml': 'test:\n  script:\n    - npm test\n'})
        check('nested repository CI runs in its own directory', {c['unit'] for c in nested['commands']} == {'a'})
        debug = report('debug-paths', {'products/settings.py': 'DEBUG = True', 'config/production.py': 'DEBUG = True'})
        check('product is not prod', [w['path'] for w in debug['warnings'] if w['rule'] == 'S19'] == ['config/production.py'])
        words_only = report('word-boundaries', {'author/authored.py': '', 'sort_order.py': '', 'borders.py': ''})
        check('author and sort_order are not surfaces', not {'auth', 'money-or-stock'} & set(words_only['surfaces']))
        for value, floor, expected in [('8', '8.2', None), ('^7.4 || ^8.2', '8.2', None), ('lts-alpine3.20', '22', None), ('>=18', '22', 'allows'), ('18', '22', 'below'), ('~> 7.1', '8.0', 'below')]:
            check('support status of ' + value, support_status(value, floor) == expected)
        gradle = report('gradle-catalog', {'settings.gradle.kts': 'include(":app")', 'gradle/libs.versions.toml': '[versions]\nktor = "3.3.0"\n[libraries]\nktor-server = { module = "io.ktor:ktor-server-core", version.ref = "ktor" }\n',
            'app/build.gradle.kts': 'plugins { id("org.springframework.boot") version "4.0.1" }\ndependencies { implementation(libs.ktor.server)\n implementation("org.springframework.boot:spring-boot-starter-web") }', 'app/src/A.kt': ''})
        found = {f['name']: f['version'] for f in units(gradle)['app']['frameworks']}
        check('Gradle catalog and versionless dependencies', found.get('io.ktor:ktor-server-core') == '3.3.0' and 'org.springframework.boot:spring-boot-starter-web' in found)
        check('Gradle scripts are not Kotlin sources', languages(gradle) == {'Kotlin': 1})
        cargo = report('cargo-inherit', {'Cargo.toml': '[workspace]\nmembers=["api"]\n[workspace.dependencies]\naxum="0.8"', 'Cargo.lock': '', 'api/Cargo.toml': '[package]\nname="api"\n[dependencies]\naxum={workspace=true}', 'api/src/main.rs': ''})
        check('Cargo workspace version is resolved', any(f['name'] == 'axum' and f['version'] == '0.8' for f in units(cargo)['api']['frameworks']))
        check('workspace members do not repeat root commands', not commands(cargo, 'api') and 'cargo test --workspace' in commands(cargo, slot='test'))
        maven = report('maven-properties', {'pom.xml': '<project><properties><jdk>21</jdk><java.version>${jdk}</java.version><pg>42.7.4</pg></properties><dependencies><dependency><groupId>org.postgresql</groupId><artifactId>postgresql</artifactId><version>${pg}</version></dependency></dependencies></project>', 'A.java': ''})
        check('Maven properties are substituted', ('java', '21') in versions(maven) and '${' not in render(maven))
        secret = report('url-credentials', {'package.json': '{"dependencies":{"express":"git+https://user:hunter2@example.org/e.git"}}'})
        check('credentials in dependency URLs are redacted', 'hunter2' not in json.dumps(secret) and 'hunter2' not in render(secret))
        example_env = report('env-example', {'.env.example': 'DATABASE_URL=postgres://u:hunter2@h/db\nREDIS=redis://h', 'a.py': ''})
        check('.env.example gives stores, never values', {'PostgreSQL', 'Redis'} <= set(example_env['data']) and 'hunter2' not in json.dumps(example_env) and not has_warning(example_env, 'S11'))
        settings = report('pnpm-settings', {'package.json': '{}', 'pnpm-workspace.yaml': 'minimumReleaseAge: 1440\n'})
        check('pnpm settings alone are not a monorepo', not settings['architecture_hints'])
        apart = report('unrelated-folders', {'a/routes/x.py': '', 'b/services/x.py': '', 'c/repositories/x.py': ''})
        check('unrelated folders are not combined into a hint', not apart['architecture_hints'])
        plain_node = report('plain-node', {'package.json': '{"scripts":{"start":"node server.js"}}', 'server.js': "require('http').createServer(h); fetch('https://api.anthropic.com/v1')"})
        check('standard-library HTTP and LLM calls are seen', {'http-api', 'outbound-http', 'llm'} <= set(plain_node['surfaces']))
        check('nothing to lock, no lockfile warning', not has_warning(plain_node, 'S17'))
        library = report('library', {'package.json': '{"name":"x","main":"i.js","files":["i.js"],"dependencies":{"ms":"2"}}', 'i.js': '', 'i.test.js': ''})
        check('library lockfile wording', has_warning(library, 'S17', 'fine for a library, required for an application'))
        app = report('flutter-shell', {'pubspec.yaml': 'name: a\ndependencies:\n  flutter:\n    sdk: flutter\n', 'pubspec.lock': '', 'lib/main.dart': '', 'android/build.gradle': '', 'android/app/build.gradle.kts': '', 'ios/Runner.xcodeproj/project.pbxproj': ''})
        check('platform shells belong to the mobile app', list(units(app)) == ['.'] and any('platform folders' in l for l in app['limits']))
        nightly = tolerant_toml('text = """\n[not-a-table]\n"""\na.b = "c"\n[t]\nx = { features = ["p", "q"], version = "1" }')
        check('fallback TOML: triple quotes, dotted keys, arrays in inline tables', nightly['a']['b'] == 'c' and nightly['t']['x'] == dict(features=['p', 'q'], version='1') and 'not-a-table' not in nightly)
        bom = fixture('bom', {'a.js': ''})
        (bom / 'package.json').write_bytes(b'\xef\xbb\xbf{"dependencies":{"express":"5"}}')
        check('byte order mark accepted', 'express' in frameworks(build_report(bom, no_toolchains=True)))
        shape = render(report('exact-shape', {
            'pnpm-lock.yaml': '', 'package.json': '{"packageManager":"pnpm@10.1.0"}', 'pnpm-workspace.yaml': 'packages:\n  - apps/*\n',
            'apps/api/package.json': '{"dependencies":{"fastify":"5.1","zod":"3.24"},"scripts":{"test":"node --test"}}', 'apps/api/routes/a.ts': '',
            'apps/api/services/a.ts': '', 'apps/api/repositories/a.ts': '', 'services/ml/pyproject.toml': '[project]\nrequires-python=">=3.12"\ndependencies=["fastapi>=0.115"]\n',
            'services/ml/uv.lock': '', 'services/ml/a.py': '', '.nvmrc': '22', 'x.lua': ''}))
        for line in ('Languages: TypeScript 3 files, Lua 1, Python 1', '  apps/api     TypeScript       pnpm (lockfile at repo root)  fastify 5.1, zod 3.24',
                     '  services/ml  Python           uv (uv.lock)                  fastapi >=0.115', '  apps/api  test: pnpm test (apps/api/package.json)'):
            check('exact shape: ' + line.strip(), line in shape.splitlines())
        check('exact shape: hints and versions', 'apps/api looks layered (routes/, services/, repositories/)' in shape and 'node 22 (.nvmrc)' in shape and
              'Lua (borrow from the nearest relative; see "Working honestly" in SKILL.md)' in shape and 'monorepo (apps/*' in shape)
        check('identical output on two runs', render(build_report(base / 'exact-shape', no_toolchains=True)) == shape)
        jdk = base / 'jdks/jdk-21/Contents/Home'
        stub(jdk / 'bin', 'java', 'unused')
        (jdk / 'release').write_text('JAVA_VERSION="21.0.2"\n')
        check('JDK version read from its release file', jdk_release(jdk / 'bin/java') == '21.0.2')
        # The Reference map lists language files after the first by bare name.
        skill = Path(__file__).resolve().parent.parent / 'SKILL.md'
        if skill.is_file():
            text = skill.read_text(encoding='utf-8', errors='replace')
            absent = [p for p in sorted({t[0] for t in TOPICS} | {'references/lang/%s.md' % n for n in LANG_REFS.values()})
                      if p not in text and not ('/lang/' in p and '`%s`' % p.rpartition('/')[2] in text)]
            check('every reference path is in the Reference map: ' + ', '.join(absent), not absent)
        loose = report('loose-code', {'a.py': '', 'svc/Cargo.toml': '[package]\nname="a"', 'svc/src/lib.rs': ''})
        check('code outside every unit is not forgotten', 'Python 1' in render(loose) and len(units(loose)) == 1)
        escaped = tolerant_toml('[target."cfg(os = \\"x\\")".dependencies]\nring = "1"\n')
        check('fallback TOML: escaped quotes in a table name', escaped['target'] == {'cfg(os = "x")': {'dependencies': {'ring': '1'}}})
        lambda_app = report('lambda', {'package.json': '{"name":"x","main":"a.js","dependencies":{"ms":"2"},"scripts":{"lint":"x"}}', 'a.js': '',
                                       'serverless.yml': 'functions:\n  a:\n    events:\n      - http:\n          path: /a\n', '.gitlab-ci.yml': 'l:\n  script:\n    - npm run lint\n'})
        check('a deployed function is an application with an HTTP API', 'http-api' in lambda_app['surfaces'] and has_warning(lambda_app, 'S17', 'package.json without'))
        same = report('pnpm-shorthand', {'package.json': '{"packageManager":"pnpm@10","scripts":{"lint":"eslint ."}}', '.gitlab-ci.yml': 'l:\n  script:\n    - pnpm lint\n'})
        check('pnpm shorthand and run form are merged', commands(same, slot='lint') == ['pnpm run lint'])
    print('self-test: %d passed, %d failed' % (passed, len(failed)))
    return 1 if failed else 0


if __name__ == '__main__':
    sys.exit(main())
