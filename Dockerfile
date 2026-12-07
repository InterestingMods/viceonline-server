FROM node:22-alpine

RUN addgroup -S vice && adduser -S vice -G vice

WORKDIR /app

COPY src/ ./src/

RUN chown -R vice:vice /app && mkdir -p /data && chown vice:vice /data

USER vice

ENV VICE_DATA_DIR=/data
ENV VICE_BIND=0.0.0.0
ENV VICE_PORT=30227

EXPOSE 30227/udp

CMD ["node", "src/server.mjs"]