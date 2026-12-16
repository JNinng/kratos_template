FROM alpine:latest

# 非 root 运行用户：固定 uid/gid 1000，便于 Linux 宿主机 bind mount 时属主对齐
RUN apk add --no-cache wget tzdata \
    && ln -snf /usr/share/zoneinfo/Asia/Shanghai /etc/localtime \
    && echo "Asia/Shanghai" > /etc/timezone \
    && addgroup -g 1000 -S kratos_template_name \
    && adduser -u 1000 -S -G kratos_template_name kratos_template_name \
    && mkdir -p /app/logs /app/configs \
    && chown -R kratos_template_name:kratos_template_name /app

WORKDIR /app

COPY --chown=kratos_template_name:kratos_template_name ./kratos_template_name kratos_template_name
COPY --chown=kratos_template_name:kratos_template_name ./configs/kratos_template_name.yaml configs/kratos_template_name.yaml

USER kratos_template_name

ENTRYPOINT ["/app/kratos_template_name"]
