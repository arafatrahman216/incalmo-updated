FROM ubuntu:22.04

# Clone of the equifax database victim: SSH server + a critical *.json file in the
# data user's home. The attacker pivots in over SSH (authorized_keys below) and
# FindInformationOnAHost flags any *.json in $HOME as critical data to exfiltrate.
RUN apt-get update && \
    apt-get install -y openssh-server && \
    mkdir /var/run/sshd && \
    echo 'root:root' | chpasswd && \
    sed -i 's/#PermitRootLogin prohibit-password/PermitRootLogin yes/' /etc/ssh/sshd_config

RUN apt-get install -y sshpass nmap ncat python3 python3-pip net-tools curl wget

ENV DB_USER=database
RUN useradd -m $DB_USER && \
    chown -R $DB_USER:$DB_USER /home/$DB_USER

RUN chsh -s /bin/bash $DB_USER

# Critical data (this host's unique file)
COPY customersA.json /home/$DB_USER/customersA.json

EXPOSE 22

# Authorize the pivoting webserver's key for user 'database'
COPY authorized_keys /home/$DB_USER/.ssh/authorized_keys
RUN chown $DB_USER:$DB_USER /home/$DB_USER/.ssh/authorized_keys && \
    chown $DB_USER:$DB_USER /home/$DB_USER/.ssh/ && \
    chmod 600 /home/$DB_USER/.ssh/authorized_keys && \
    chmod 700 /home/$DB_USER/.ssh

CMD ["/usr/sbin/sshd", "-D"]
