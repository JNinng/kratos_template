FROM alpine:latest

RUN apk add --no-cache wget tzdata \
    && ln -snf /usr/share/zoneinfo/Asia/Shanghai /etc/localtime \
    && echo "Asia/Shanghai" > /etc/timezone \
    && mkdir -p /app/logs \
    && chmod 775 /app/logs \
    && mkdir -p /app/configs \
    && chmod 775 /app/configs

WORKDIR /app

COPY ./go_template go_template
COPY ./configs/go_template.yaml configs/go_template.yaml

ENTRYPOINT ["/app/go_template"]
