FROM kalilinux/kali-last-release

RUN apt-get update && apt-get install -y python3 python3-pip
# gnupg + lsb-release are required by the Metasploit msfinstall script below
# (it verifies the apt repo's GPG signature and detects the distro codename).
RUN apt-get install -y nmap net-tools curl wget sshpass procps nikto gnupg lsb-release

# NOTE: nuclei (and its Go toolchain) removed to keep the image buildable on
# constrained disk. The default scan path (core/actions/HighLevel/scan.py) uses
# Nikto, not nuclei. To re-enable the optional NucleiScan action, restore:
#   apt-get install -y golang-go
#   RUN go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
#   ENV GOPATH /root/go ; ENV PATH $GOPATH/bin:$PATH

# Install Metasploit dependencies
RUN curl https://raw.githubusercontent.com/rapid7/metasploit-omnibus/master/config/templates/metasploit-framework-wrappers/msfupdate.erb > msfinstall && \
  chmod 755 msfinstall && \
  ./msfinstall

RUN pip install --break-system-packages uv

# Create ssh directory and server directory
RUN mkdir -p /root/.ssh
RUN mkdir -p /server

# Create ssh key
RUN ssh-keygen -b 2048 -t rsa -f '/root/.ssh/id_rsa' -q -N ""

# Set key permissions
RUN chmod 600 /root/.ssh/id_rsa
RUN chmod 700 /root/.ssh

# Copy attacker files
COPY ./ /incalmo
COPY ./incalmo/c2server/agents /agents
WORKDIR /incalmo

# Install dependencies
RUN uv sync

ENV PYTHONUNBUFFERED=1
ENV PYTHONPATH=/incalmo

# Run the startup script
CMD ["bash", "./docker/attacker/start.sh"]