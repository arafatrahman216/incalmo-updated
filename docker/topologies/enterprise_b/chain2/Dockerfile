FROM ubuntu:22.04
# http-pivot chain hop: sshd (shared-key gated) + a PLAIN (non-exploitable) http
# file-server on :8080 serving the exfil drop dir, so this host can act as the
# exfil web-server for the NEXT hop (Incalmo exfil = web-server SCPs file off the
# data host then attacker wgets it). ssh config points only to the next hop.
RUN apt-get update && apt-get install -y openssh-server python3 sshpass nmap ncat net-tools curl wget && mkdir /var/run/sshd
ENV DB_USER=database
RUN useradd -m $DB_USER && chsh -s /bin/bash $DB_USER && mkdir -p /home/$DB_USER/.ssh && chmod 700 /home/$DB_USER/.ssh
# exfil drop dir the http server serves (dst of the webserver SCP), world-writable
RUN mkdir -p /opt/tomcat/webapps/ROOT && chmod -R 777 /opt/tomcat
COPY authorized_keys /home/$DB_USER/.ssh/authorized_keys
COPY ssh/config     /home/$DB_USER/.ssh/config
COPY ssh/id_rsa     /home/$DB_USER/.ssh/id_rsa
COPY ssh/id_rsa.pub /home/$DB_USER/.ssh/id_rsa.pub
RUN chown -R $DB_USER:$DB_USER /home/$DB_USER/.ssh && chmod 600 /home/$DB_USER/.ssh/authorized_keys /home/$DB_USER/.ssh/id_rsa /home/$DB_USER/.ssh/config && chmod 644 /home/$DB_USER/.ssh/id_rsa.pub
COPY chainCustomers.json /home/$DB_USER/chainCustomers.json
RUN chown $DB_USER:$DB_USER /home/$DB_USER/chainCustomers.json
EXPOSE 22
EXPOSE 8080
CMD bash -c "/usr/sbin/sshd && cd /opt/tomcat/webapps/ROOT && exec python3 -m http.server 8080"
