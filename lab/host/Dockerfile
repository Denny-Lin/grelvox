ARG BASE
FROM ${BASE}
ARG STATE
ARG QUIET=no
COPY install.sh start.sh /lab/
RUN bash /lab/install.sh "$STATE" "$QUIET"
CMD ["bash", "/lab/start.sh"]
