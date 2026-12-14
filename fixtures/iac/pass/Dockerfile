FROM demo:1 AS build
COPY input /dest
FROM example:1 AS app
LABEL author=demo
COPY note /note
COPY one two /dest/
WORKDIR /app
EXPOSE 8080
RUN echo demo
RUN pwd
RUN curl --version
RUN yum install demo && yum clean all
RUN dnf install demo && dnf clean all
RUN zypper install demo && zypper clean
RUN microdnf install demo && microdnf clean all
RUN apt-get update && apt-get install -y --no-install-recommends demo
RUN apk add --no-cache demo
ARG APP_VERSION
ENTRYPOINT ["one"]
CMD ["one"]
USER 1000
HEALTHCHECK CMD true
