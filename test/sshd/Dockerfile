FROM alpine:3.20
RUN apk add --no-cache openssh \
 && ssh-keygen -A \
 && adduser -D tester \
 && sed -i 's/^tester:!/tester:*/' /etc/shadow \
 && mkdir -p /home/tester/.ssh \
 && sed -i -E '/^#?(AllowTcpForwarding|StrictModes|PasswordAuthentication)/d' /etc/ssh/sshd_config \
 && printf 'AllowTcpForwarding yes\nStrictModes no\nPasswordAuthentication no\n' >> /etc/ssh/sshd_config
EXPOSE 22
CMD ["/usr/sbin/sshd", "-D", "-e"]
