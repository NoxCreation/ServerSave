//! Files over SFTP against a real OpenSSH server on loopback.
mod common;
use common::*;
use serversave_core::{
    error::Code,
    remote::{Kind, Moved, Remote, Watch},
    secrets::MemorySecrets,
    ssh::{probe, Ssh},
};
use std::{
    fs,
    sync::{Arc, Mutex},
};

#[tokio::test(flavor = "multi_thread")]
async fn files_are_listed_edited_uploaded_and_downloaded() {
    let sshd = Sshd::start();
    let print = probe("127.0.0.1", sshd.port).await.unwrap();
    let ssh = Arc::new(Ssh::connect(&sshd.server(Some(print), vec![]), &MemorySecrets::default()).await.unwrap());
    let vps = sshd.dir.path().join("vps");
    fs::create_dir_all(vps.join("b folder/deep")).unwrap();
    fs::write(vps.join("a 'quote.conf"), "server {}\n").unwrap();
    fs::write(vps.join("b folder/deep/x.bin"), [0, 1, 2]).unwrap();
    fs::write(vps.join("b folder/empty"), "").unwrap();
    let big: Vec<u8> = (0..3_000_000u32).map(|i| (i * 7) as u8).collect();
    fs::write(vps.join("b folder/big"), &big).unwrap();
    let d = unix(&vps);
    let r = Remote::open(ssh.clone()).await.unwrap();

    let names = |l: &[serversave_core::remote::Entry]| l.iter().map(|e| e.name.clone()).collect::<Vec<_>>();
    let l = r.list(&d).await.unwrap();
    assert_eq!(names(&l), ["b folder", "a 'quote.conf"]);
    assert!(l[0].kind == Kind::Folder && l[1].kind == Kind::File && l[1].size == 10 && l[1].mtime > 0);
    assert_eq!(r.list(&format!("{d}/no")).await.err().unwrap().code, Code::NotFound);

    // Editing keeps the previous version and never overwrites somebody else's change.
    let conf = format!("{d}/a 'quote.conf");
    let t = r.read(&conf).await.unwrap();
    assert_eq!(t.text.as_deref(), Some("server {}\n"));
    let saved = r.save(&conf, "server { ñ }\n", Some(&t.seal)).await.unwrap();
    assert!(saved.text.as_ref().unwrap().starts_with("Previous version: "));
    assert_eq!(fs::read_to_string(vps.join("a 'quote.conf")).unwrap(), "server { ñ }\n");
    assert_eq!(r.save(&conf, "x", Some(&t.seal)).await.err().unwrap().code, Code::Busy);
    assert_eq!(r.save(&conf, "x", None).await.err().unwrap().code, Code::Invalid);
    // Twice within a second keeps both previous versions, and a missing file does not come back.
    let one = r.save(&conf, "one", Some(&saved.seal)).await.unwrap();
    let two = r.save(&conf, "two", Some(&one.seal)).await.unwrap();
    let three = r.save(&conf, "three", Some(&two.seal)).await.unwrap();
    let kept = |t: &serversave_core::remote::Text| {
        let note = t.text.clone().unwrap();
        note.lines().next().unwrap().strip_prefix("Previous version: ").unwrap().to_string()
    };
    for (saved, before) in [(&one, "server { ñ }\n"), (&two, "one"), (&three, "two")] {
        assert_eq!(ssh.exec(&format!("cat '{}'", kept(saved).replace('\'', "'\\''"))).await.unwrap().text(), before);
    }
    let gone = format!("{d}/gone");
    let g = r.save(&gone, "a", None).await.unwrap();
    fs::remove_file(vps.join("gone")).unwrap();
    assert_eq!(r.save(&gone, "b", Some(&g.seal)).await.err().unwrap().code, Code::NotFound);
    assert!(!vps.join("gone").exists());
    assert_eq!(r.delete(&gone).await.err().unwrap().code, Code::NotFound);
    r.save(&format!("{d}/new"), "", None).await.unwrap();
    assert!(vps.join("new").exists());
    assert!(r.read(&format!("{d}/b folder/deep/x.bin")).await.unwrap().text.is_none(), "it is not text");
    assert!(r.read(&format!("{d}/b folder/big")).await.unwrap().text.is_none(), "it is too large");

    // A folder comes complete, and what was already here stays.
    let seen = Mutex::new(Vec::<Moved>::new());
    let note = |m: Moved| seen.lock().unwrap().push(m);
    let watch = Watch { progress: &note, stop: Default::default() };
    let here = tempfile::tempdir().unwrap();
    fs::write(here.path().join("b folder"), "mine").unwrap();
    let made = r.download(&[format!("{d}/b folder"), conf.clone()], here.path(), &watch).await.unwrap();
    assert_eq!(made, [here.path().join("b folder (2)"), here.path().join("a 'quote.conf")]);
    assert_eq!(fs::read(here.path().join("b folder")).unwrap(), b"mine");
    assert!(fs::read(made[0].join("big")).unwrap() == big);
    assert_eq!(fs::read(made[0].join("deep/x.bin")).unwrap(), [0, 1, 2]);
    assert!(made[0].join("empty").exists());
    assert_eq!(seen.lock().unwrap()[0].total, 3_000_003 + 5);

    // Uploading replaces only when told, and leaves nothing half done.
    fs::write(made[0].join("empty"), "now with text").unwrap();
    fs::rename(&made[0], here.path().join("up")).unwrap();
    let up = [here.path().join("up")];
    r.upload(&up, &d, false, &watch).await.unwrap();
    assert!(fs::read(vps.join("up/big")).unwrap() == big);
    fs::write(up[0].join("empty"), "second").unwrap();
    assert_eq!(r.upload(&up, &d, false, &watch).await.err().unwrap().code, Code::Invalid);
    assert_eq!(fs::read_to_string(vps.join("up/empty")).unwrap(), "now with text");
    r.upload(&up, &d, true, &watch).await.unwrap();
    assert_eq!(fs::read_to_string(vps.join("up/empty")).unwrap(), "second");
    // Without space for the new content, the file of the server stays as it was.
    let bin = sshd.dir.path().join("bin");
    let full =
        "#!/bin/sh\ncase \"$1\" in *.old) ;; */.serversave-*) printf NE; exit 1;; esac\nexec /usr/bin/cat \"$@\"\n";
    fs::write(bin.join("cat"), full).unwrap();
    fs::write(up[0].join("empty"), "third").unwrap();
    assert!(r.upload(&up, &d, true, &watch).await.is_err());
    assert_eq!(fs::read_to_string(vps.join("up/empty")).unwrap(), "second");
    assert!(names(&r.list(&format!("{d}/up")).await.unwrap()).iter().all(|n| !n.starts_with(".serversave")));
    fs::remove_file(bin.join("cat")).unwrap();
    let stopped = Watch { progress: &note, stop: Default::default() };
    stopped.stop.cancel();
    assert!(r.upload(&up, &format!("{d}/b folder"), false, &stopped).await.is_err());
    // Cancelled while it travels.
    let stop = tokio_util::sync::CancellationToken::new();
    let cut = |_: Moved| stop.cancel();
    let during = Watch { progress: &cut, stop: stop.clone() };
    assert!(r.upload(&[up[0].join("big")], &format!("{d}/b folder/deep"), false, &during).await.is_err());
    assert_eq!(names(&r.list(&format!("{d}/b folder/deep")).await.unwrap()), ["x.bin"]);

    // Names and folders.
    r.create_folder(&format!("{d}/made")).await.unwrap();
    assert!(r.create_folder(&format!("{d}/made")).await.is_err());
    assert_eq!(r.rename(&format!("{d}/new"), &conf).await.err().unwrap().code, Code::Invalid);
    r.rename(&format!("{d}/new"), &format!("{d}/made/newer")).await.unwrap();
    assert!(vps.join("made/newer").exists());
    r.delete(&format!("{d}/made")).await.unwrap();
    assert!(!vps.join("made").exists() && vps.join("up").exists());
    for bad in ["/", "/etc", "/etc/", "relative", "/a/../../etc/x"] {
        assert!(r.rename(bad, &format!("{d}/x")).await.is_err());
        assert_eq!(r.delete(bad).await.err().unwrap().code, Code::Invalid, "{bad}");
    }
}
