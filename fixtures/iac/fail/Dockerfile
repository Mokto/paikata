FROM demo AS build
COPY --from=build /input /dest
FROM example:latest AS build
MAINTAINER Demo
ADD note /note
COPY one two /dest
WORKDIR relative
WORKDIR /proc/demo
EXPOSE 22 70000
RUN sudo echo demo
RUN cd /tmp && pwd
RUN wget --version && curl --version
RUN yum install demo
RUN dnf install demo
RUN zypper install demo
RUN microdnf install demo
RUN apt-get update
RUN apt-get install demo
RUN apk add demo
ARG DEMO_SECRET
ENTRYPOINT ["one"]
ENTRYPOINT ["two"]
CMD ["one"]
CMD ["two"]
USER root
