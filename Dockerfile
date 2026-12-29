# 認可サーバのコンテナ（クラウドに置くとき＝docs/deploy.md）。テストは CI で流すので、ここでは流さない。
FROM eclipse-temurin:17-jdk AS build
WORKDIR /src
COPY .mvn .mvn
COPY mvnw pom.xml ./
RUN ./mvnw -B -ntp -q dependency:go-offline
COPY src src
RUN ./mvnw -B -ntp -q package -DskipTests && cp target/auth-server-*.jar /app.jar

FROM eclipse-temurin:17-jre
RUN useradd --system --uid 10001 app
COPY --from=build /app.jar /app/app.jar
# DB（Supabase）の証明書を確かめる CA を、Java の信頼する CA に足す（docs/deploy.md §4）。公開の CA もそのまま信頼する。
# DB_URL は sslmode=verify-full&sslfactory=org.postgresql.ssl.DefaultJavaSSLFactory（DatabaseTls が起動のときに確かめる）
COPY src/main/docker/supabase-root-2021.crt /tmp/db-ca.crt
RUN keytool -importcert -noprompt -cacerts -storepass changeit -alias supabase-root-2021 -file /tmp/db-ca.crt && rm /tmp/db-ca.crt
USER app
# 無料枠のメモリ 512 MB に収める（docs/deploy.md §5 で測った値）。ヒープはコンテナのメモリの割合で決める
ENV JAVA_TOOL_OPTIONS="-XX:MaxRAMPercentage=60 -XX:+UseSerialGC -Xss512k -XX:ReservedCodeCacheSize=48m -XX:MaxMetaspaceSize=160m -XX:+ExitOnOutOfMemoryError"
EXPOSE 8080
ENTRYPOINT ["java", "-jar", "/app/app.jar"]
