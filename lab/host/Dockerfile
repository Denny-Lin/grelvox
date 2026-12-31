ARG BASE
FROM ${BASE}
ARG STATE
ARG QUIET=no
ARG ROLE=web
COPY install.sh start.sh more.sh start-more.sh rest.sh /lab/
RUN bash /lab/install.sh "$STATE" "$QUIET" "$ROLE"
ENV ROLE=$ROLE
CMD ["bash", "/lab/start.sh"]
