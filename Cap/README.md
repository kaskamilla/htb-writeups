# Cap — HackTheBox Writeup

**Platform:** HackTheBox | **Difficulty:** Easy | **Target IP:** 10.129.143.45 | **Attacker IP:** 10.10.15.130

## Machine info

![Machine info](images/01-machine-card.png)

## Summary

**Cap** is a HackTheBox machine built around an IDOR vulnerability in a custom Security Dashboard web application. The vulnerability exposes packet captures without any ownership check, leaking FTP credentials that were reused for SSH access. A cap_setuid Linux capability left on the Python 3.8 interpreter allows direct privilege escalation to root.

**Attack chain:** IDOR in Security Dashboard → FTP credentials in PCAP capture → SSH access → cap_setuid on python3.8 → Root

## 1. Reconnaissance

Reconnaissance began with a TCP port scan.

```
nmap -sS -sV -sC -oN scan.txt 10.129.143.45

PORT   STATE SERVICE VERSION
21/tcp open  ftp     vsftpd 3.0.3
22/tcp open  ssh     OpenSSH 8.2p1 Ubuntu 4ubuntu0.2 (Ubuntu Linux; protocol 2.0)
| ssh-hostkey: 
|   3072 fa:80:a9:b2:ca:3b:88:69:a4:28:9e:39:0d:27:d5:75 (RSA)
|   256 96:d8:f8:e3:e8:f7:71:36:c5:49:d5:9d:b6:a4:c9:0c (ECDSA)
|_  256 3f:d0:ff:91:eb:3b:f6:e1:9f:2e:8d:de:b3:de:b2:18 (ED25519)
80/tcp open  http    Gunicorn
|_http-title: Security Dashboard
|_http-server-header: gunicorn
Service Info: OSs: Unix, Linux; CPE: cpe:/o:linux:linux_kernel
```

Three ports were open: FTP running `vsftpd` 3.0.3, SSH running `OpenSSH` 8.2p1 and an HTTP service running `Gunicorn` that served a page titled `Security Dashboard`.

## 2. Security Dashboard IDOR — Leaking FTP Credentials from a PCAP Capture

The web application on port 80 is a custom `Security Dashboard`, offering a `Security Snapshot` feature that captures 5 seconds of live traffic on the host and serves the resulting packet capture for download.

![Dashboard](images/02-dashboard.png)

Captures are served from a sequentially numbered endpoint, `/data/<id>`. Accessing the `Security Snapshot` feature generated and returned `/data/1`, the current session's own capture, which was downloaded.

![Security Snapshot data for /data/1](images/03-data-1-security-snapshot.png)

Browsing directly to `/data/0`, a lower ID belonging to an earlier session, also returned a capture with no check tying it to the current session. Its capture was downloaded as well.

![Security Snapshot data for /data/0](images/04-data-0-security-snapshot.png)

Both captures were opened in `Wireshark`. `1.pcap` contained no credentials, while `0.pcap` revealed a plaintext FTP control-channel session with a successful login:

```
220 (vsFTPd 3.0.3)
USER nathan
331 Please specify the password.
PASS Buck3tH4TF0RM3!
230 Login successful.
SYST
215 UNIX Type: L8
PORT 192,168,196,1,212,140
200 PORT command successful. Consider using PASV.
LIST
150 Here comes the directory listing.
226 Directory send OK.
PORT 192,168,196,1,212,141
200 PORT command successful. Consider using PASV.
LIST -al
150 Here comes the directory listing.
226 Directory send OK.
TYPE I
200 Switching to Binary mode.
PORT 192,168,196,1,212,143
200 PORT command successful. Consider using PASV.
RETR notes.txt
550 Failed to open file.
QUIT
221 Goodbye.
```

This exposed valid credentials: `nathan` / `Buck3tH4TF0RM3!`.

## 3. SSH Access as nathan

Since SSH was also open, the credentials found in the capture were reused to authenticate directly as `nathan`:

![SSH login](images/05-ssh-login.png)

![User target file](images/06-user-flag.png)

## 4. Privilege Escalation to Root

`sudo -l` showed `nathan` had no sudo rights on `cap` and `find / -perm -4000` only turned up standard Ubuntu SUID binaries, neither of which led anywhere.

Checking Linux capabilities with `getcap -r / 2>/dev/null` instead showed `/usr/bin/python3.8` holding `cap_setuid`, alongside standard networking capabilities on a few other binaries:

```
getcap -r / 2>/dev/null

/usr/bin/python3.8 = cap_setuid,cap_net_bind_service+eip
/usr/bin/ping = cap_net_raw+ep
/usr/bin/traceroute6.iputils = cap_net_raw+ep
/usr/bin/mtr-packet = cap_net_raw+ep
/usr/lib/x86_64-linux-gnu/gstreamer1.0/gstreamer-1.0/gst-ptp-helper = cap_net_bind_service,cap_net_admin+ep
```

The `cap_setuid` capability lets `python3.8` set its own UID, which is enough to spawn a root shell directly:

![Privilege escalation via python3.8 capability](images/07-privesc-python-capability.png)

![Root target file](images/08-root-flag.png)

## Root Cause & Remediation

| Issue | Fix |
|---|---|
| The `/data/<id>` endpoint in the `Security Dashboard` is vulnerable to IDOR, serving packet captures with no ownership or authorization check and letting any user download another session's capture. | Tie each capture to the requesting session/user and enforce authorization on every `/data/<id>` request. |
| FTP transmits credentials in plaintext. The exposed credentials for `nathan` were also valid for SSH. | Avoid plaintext protocols like FTP for credentialed access and use distinct credentials per service. |
| `/usr/bin/python3.8` was granted the `cap_setuid` Linux capability, letting any user able to run it escalate to root. | Remove unnecessary capabilities from interpreters, e.g. `setcap -r cap_setuid /usr/bin/python3.8`. Audit `getcap -r /` regularly. |
