//! Mail against a real Dovecot and an SMTP server that delivers to it.
//!
//! Needs `MAIL_HOST` with IMAP on 2993 (TLS) and 2143 (STARTTLS), SMTP on 2465 and 2587, a certificate
//! nobody vouches for, and two empty accounts: `ana@mail.test` (`clave Ñ"1\2`) and `bob@mail.test` (`bob-pass`).
use serversave_core::{
    engine::Engine,
    error::Code,
    mail::{Account, Draft, Endpoint, Link, Mail, Mark, Place, Role, Search, Security},
    secrets::{MemorySecrets, SecretStore},
};
use std::{sync::Arc, time::Duration};

const ANA: &str = "clave Ñ\"1\\2";

fn account(id: &str, tls: bool) -> Account {
    let host = std::env::var("MAIL_HOST").unwrap();
    let e = |port, security| Endpoint { host: host.clone(), port, security };
    let (imap, smtp) = if tls {
        (e(2993, Security::Tls), e(2465, Security::Tls))
    } else {
        (e(2143, Security::Starttls), e(2587, Security::Starttls))
    };
    Account {
        id: id.into(),
        name: format!("Señor {id}"),
        address: format!("{id}@mail.test"),
        user: format!("{id}@mail.test"),
        imap,
        smtp,
        server_id: None,
        certificate: None,
    }
}

#[tokio::test]
#[ignore = "needs a mail server"]
async fn real_mail() {
    let dir = tempfile::tempdir().unwrap();
    let secrets = Arc::new(MemorySecrets::default());
    let engine =
        Engine::open(dir.path().join("cfg"), dir.path().join("copies"), secrets.clone(), Arc::new(|_| {})).unwrap();
    let mail = Mail::new(engine.clone());

    // A certificate nobody vouches for is shown, and only the accepted one works.
    let mut ana = account("ana", true);
    let e = mail.save(ana.clone(), Some(ANA.into())).await.unwrap_err();
    assert_eq!((e.code, e.detail.len()), (Code::Certificate, 95), "{e:?}");
    assert!(engine.config().mail.is_empty());
    ana.certificate = Some(e.detail.replace(&e.detail[..2], "zz"));
    assert_eq!(mail.test(&ana, Some(ANA.into())).await.unwrap_err().code, Code::Certificate);
    ana.certificate = Some(e.detail.clone());
    let wrong = mail.save(ana.clone(), Some("no".into())).await.unwrap_err();
    assert_eq!(wrong.code, Code::Auth, "{wrong:?}");
    mail.save(ana.clone(), Some(ANA.into())).await.unwrap();
    let mut bob = account("bob", false);
    bob.certificate = Some(e.detail);
    mail.save(bob.clone(), Some("bob-pass".into())).await.unwrap();
    assert!(!std::fs::read_to_string(dir.path().join("cfg/config.json")).unwrap().contains("bob-pass"));
    // The stored password never goes to another server.
    let mut moved = bob.clone();
    moved.imap.host = "127.0.0.1".into();
    moved.imap.port = 9;
    assert_eq!(mail.test(&moved, None).await.unwrap_err().code, Code::Auth);

    // Ana writes to Bob, with a hidden copy for herself.
    let file = dir.path().join("factura nº1.bin");
    let bytes: Vec<u8> = (0..60_000u32).map(|n| (n * 7 % 256) as u8).collect();
    std::fs::write(&file, &bytes).unwrap();
    let draft = Draft {
        to: vec!["Bob <bob@mail.test>".into()],
        bcc: vec!["ana@mail.test".into()],
        subject: "¿Reunión mañana?".into(),
        text: "Hola Bob\n.\nun saludo ñandú".into(),
        attachments: vec![file.to_string_lossy().into()],
        ..Default::default()
    };
    assert!(mail.send("ana", draft.clone()).await.unwrap().is_none());
    let nobody = Draft { to: vec!["ghost@mail.test".into(), "bob@mail.test".into()], ..draft.clone() };
    let e = mail.send("ana", nobody).await.unwrap_err();
    assert!(e.code == Code::Mail && e.detail.contains("ghost@mail.test"), "{e:?}");

    // One arrived, one is kept as sent, and the refused one is nowhere.
    let folders = mail.folders("ana").await.unwrap();
    assert_eq!(folders[0].role, Role::Inbox);
    assert_eq!((folders[0].total, folders[0].unread), (1, 1), "{folders:?}");
    let sent = folders.iter().find(|f| f.role == Role::Sent).unwrap();
    assert_eq!((sent.total, sent.unread), (1, 0));
    let page = mail.messages("bob", "INBOX", &Search::default(), 0).await.unwrap();
    assert_eq!((page.total, page.messages.len()), (1, 1));
    let m = &page.messages[0];
    assert_eq!((m.subject.as_str(), m.from[0].name.as_str()), ("¿Reunión mañana?", "Señor ana"));
    assert!(m.attached && !m.read && !m.starred);
    let at = Place { folder: "INBOX".into(), validity: page.validity };
    let full = mail.message("bob", &at, m.uid, false).await.unwrap();
    assert_eq!(full.text.trim_end(), "Hola Bob\n.\nun saludo ñandú");
    assert!(!format!("{full:?}").contains("ana@mail.test, bcc"));
    let into = dir.path().join("saved.bin");
    mail.save_attachment("bob", &at, m.uid, full.attachments[0].index, &into).await.unwrap();
    assert_eq!(std::fs::read(&into).unwrap(), bytes);
    // Reading it does not mark it by itself.
    assert!(!mail.messages("bob", "INBOX", &Search::default(), 0).await.unwrap().messages[0].read);
    mail.mark("bob", &at, &[m.uid], Mark::Read, true).await.unwrap();
    mail.mark("bob", &at, &[m.uid], Mark::Starred, true).await.unwrap();

    // Search, in the text and with letters that are not ASCII.
    assert_eq!(mail.messages("bob", "INBOX", &Search::words("ñandú"), 0).await.unwrap().messages.len(), 1);
    assert_eq!(mail.messages("bob", "INBOX", &Search::words("nada \"de\" esto\\"), 0).await.unwrap().total, 0);
    // By the domain of who writes, or of who receives in what was sent. Half a domain is enough, but not its end.
    let of = |domain: &str, words: &str, sent| Search { domain: domain.into(), words: words.into(), sent };
    for (domain, words, total) in
        [("@Mail.test", "", 1), ("mail", "ñandú", 1), ("mail.test", "nothing", 0), ("test", "", 0), ("x.com", "", 0)]
    {
        assert_eq!(mail.messages("bob", "INBOX", &of(domain, words, false), 0).await.unwrap().total, total, "{domain}");
    }
    assert_eq!(mail.messages("ana", &sent.id, &of("mail.test", "", true), 0).await.unwrap().total, 1);
    assert_eq!(mail.messages("ana", &sent.id, &of("x.com", "", true), 0).await.unwrap().total, 0);

    // Bob answers, and forwards with the attachment.
    let answer = Draft {
        to: vec!["ana@mail.test".into()],
        subject: "Re: ¿Reunión mañana?".into(),
        text: "Sí".into(),
        original: Some((Link::Answer, at.clone(), m.uid)),
        ..Default::default()
    };
    assert!(mail.send("bob", answer).await.unwrap().is_none());
    let seen = &mail.messages("bob", "INBOX", &Search::default(), 0).await.unwrap().messages[0];
    assert!(seen.read && seen.starred && seen.answered);
    let forward = Draft {
        to: vec!["ana@mail.test".into()],
        subject: "Fwd".into(),
        original: Some((Link::Forward, at.clone(), m.uid)),
        ..Default::default()
    };
    assert!(mail.send("bob", forward).await.unwrap().is_none());
    let inbox = mail.messages("ana", "INBOX", &Search::default(), 0).await.unwrap();
    assert_eq!(
        inbox.messages.iter().map(|m| m.subject.as_str()).collect::<Vec<_>>(),
        ["Fwd", "Re: ¿Reunión mañana?", "¿Reunión mañana?"]
    );
    let here = Place { folder: "INBOX".into(), validity: inbox.validity };
    let got = mail.message("ana", &here, inbox.messages[0].uid, false).await.unwrap();
    assert_eq!(got.attachments[0].size, bytes.len());

    // Delete goes to the trash; only from there it is erased, and nothing else is.
    let first = inbox.messages[2].uid;
    assert_eq!(mail.delete("ana", &here, &[first], true).await.unwrap_err().code, Code::Invalid);
    mail.delete("ana", &here, &[first], false).await.unwrap();
    assert_eq!(mail.messages("ana", "INBOX", &Search::default(), 0).await.unwrap().total, 2);
    let trash = mail.messages("ana", "Trash", &Search::default(), 0).await.unwrap();
    assert_eq!(trash.messages[0].subject, "¿Reunión mañana?");
    let bin = Place { folder: "Trash".into(), validity: trash.validity };
    mail.relocate("ana", &bin, &[trash.messages[0].uid], "INBOX").await.unwrap();
    let back = mail.messages("ana", "INBOX", &Search::default(), 0).await.unwrap();
    assert_eq!(back.total, 3);
    let uid = back.messages.iter().find(|m| m.subject == "¿Reunión mañana?").unwrap().uid;
    mail.delete("ana", &here, &[uid], false).await.unwrap();
    let trash = mail.messages("ana", "Trash", &Search::default(), 0).await.unwrap();
    mail.delete("ana", &bin, &[trash.messages[0].uid], true).await.unwrap();
    assert_eq!(mail.messages("ana", "Trash", &Search::default(), 0).await.unwrap().total, 0);
    assert_eq!(mail.messages("ana", "INBOX", &Search::default(), 0).await.unwrap().total, 2);
    // Numbers of another time of the folder are refused.
    let old = Place { validity: here.validity + 1, ..here.clone() };
    assert_eq!(mail.delete("ana", &old, &[1], false).await.unwrap_err().code, Code::NotFound);

    // Pages.
    for n in 0..54 {
        let d = Draft { to: vec!["bob@mail.test".into()], subject: format!("n{n}"), ..Default::default() };
        mail.send("bob", d).await.unwrap();
    }
    let (one, two) = (
        mail.messages("bob", "INBOX", &Search::default(), 0).await.unwrap(),
        mail.messages("bob", "INBOX", &Search::default(), 50).await.unwrap(),
    );
    assert_eq!((one.total, one.messages.len(), two.messages.len()), (55, 50, 5));
    assert_eq!((one.messages[0].subject.as_str(), two.messages[4].subject.as_str()), ("n53", "¿Reunión mañana?"));

    // An idle connection still works, a cancelled operation does not break the next one, and a
    // refused password is not sent again.
    tokio::time::sleep(Duration::from_secs(21)).await;
    let _ = tokio::time::timeout(Duration::from_millis(3), mail.messages("bob", "INBOX", &Search::words("n"), 0)).await;
    assert_eq!(mail.messages("bob", "INBOX", &Search::default(), 0).await.unwrap().total, 55);
    secrets.set("mail:ana", "changed").unwrap();
    let again = Mail::new(engine.clone());
    assert_eq!(again.folders("ana").await.unwrap_err().code, Code::Auth);
    secrets.set("mail:ana", ANA).unwrap();
    assert_eq!(again.folders("ana").await.unwrap_err().code, Code::Auth);
    mail.remove("ana").unwrap();
    assert!(secrets.get("mail:ana").unwrap().is_none() && engine.config().mail.len() == 1);
}
