# mailbag and unbag

Mail for a company of one, in two small C programs for Linux, no libraries.

- **mailbag** listens on TCP port 25 and puts every message in a file. It never
  sends, relays or bounces anything, and it doesn't look inside.
- **unbag** demangles those files: text, HTML and attachments, decoded.

The one that faces the internet stays simple, and the one that handles the
mangling runs later, as you, on files.

```sh
make
sudo ./mailbag -u YOU -d example.com /home/YOU/mail    # DIR, or else the current directory
./unbag ~/mail/*.eml                                   # any time, as often as you like
```

```
mail/20270102-054122-415430-1.eml               the message, byte for byte
mail/20270102-054122-415430-1/message.txt       who, when, subject, text, list of files
mail/20270102-054122-415430-1/body.html         if there is one
mail/20270102-054122-415430-1/invoice.pdf       the attachments
```

## mailbag

| option | |
|---|---|
| `-d DOMAIN` | only take mail for this domain, repeatable. Without it, mail for anyone is taken (and kept, never passed on), and spammers will fill the disk |
| `-n NAME` | the server's name (default `mail.DOMAIN`, which is what `nsa` answers for MX) |
| `-u USER` | become USER once port 25 is open. Required when started as root |
| `-b ADDR`, `-p PORT` | where to listen (default: everywhere, port 25) |
| `-m MB` | biggest message (default 50) |

- Any name at the domain works: there is no list of mailboxes.
- `Return-Path`, `Delivered-To` and `Received` lines are added on top: who it was
  really from and for, which the message itself needn't say truthfully.
- The sender hears "250" only once the message is synced to the disk. If it can't
  be stored, or the disk is nearly full, the sender is told to try again later.
- A message in progress is a hidden `.part` file. One left by a crash is rubbish.
- It prints one line per message, or per refusal.

## unbag

- All text becomes UTF-8. Terminal control codes are taken out of `message.txt`,
  so `cat` is safe.
- Attachment names are made harmless: no directories, no hidden files, no tricks
  with text direction. **What is in the attachments is not checked.**
- If a mail has only HTML, `message.txt` has a rough text version of it.
- `body.html` is as sent. Opening it in a browser can load remote images, which
  tells the sender you read it.
- Mail that has been unbagged is skipped. Delete its directory to do it again.

## Limits

- **No encryption.** There is no STARTTLS, so mail crosses the internet in clear
  text. Most senders accept that; one set to require TLS will not deliver.
- **No spam filter**, and no SPF, DKIM or DMARC checks: anyone can claim to be
  anyone. The address in the `Received` line is the only part that is certain.
- Many home internet providers block port 25. Check from outside.
- At most 128 connections, 20 from one address.

## Tests

`make -j6 test` runs the suite against normal and ASan/UBSan builds.
