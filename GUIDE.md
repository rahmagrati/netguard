# How we work together with Git

A short guide for the 4 of us. You only need **5 commands**.

## First time only (once per computer)

1. Install Git: https://git-scm.com/downloads (keep all the default options).
2. Open a terminal (PowerShell or Git Bash) and tell Git who you are:

   ```
   git config --global user.name "Your Name"
   git config --global user.email "your-github-email@example.com"
   ```

3. Download the project:

   ```
   git clone https://github.com/rahmagrati/netguard.git
   cd netguard
   ```

   If a GitHub sign-in window opens, sign in with your browser.

## Every time you work: pull → code → commit → push

Always run these commands from inside the `netguard` folder.

**1. Pull (get your teammates' latest work). Do this BEFORE you start coding.**

```
git pull
```

**2. Code.** Edit your file (for example `src/capture.c`). Check that it compiles:

```
gcc -Wall -Iinclude src/*.c -o netguard
```

**3. Commit (save a snapshot on your computer).**

```
git add .
git commit -m "Short sentence saying what you did"
```

Example: `git commit -m "Read packets from test1.txt"`

**4. Push (send your snapshot to GitHub so the others get it).**

```
git push
```

That's it. Repeat this every time you work.

## Golden rules

- **Pull before you start, push when you finish.**
- **Each person works in their own file**:
  Eyes → `src/capture.c`, Brain → `src/detection.c`, Memory → `src/storage.c`, Face → `src/display.c`.
  This way we almost never get in each other's way.
- **Only push code that compiles.** If it doesn't compile, it breaks the project for everyone.
- **Tell the team before changing `include/netguard.h`**, because everyone uses it.
- Commit often, with clear messages.

## If something goes wrong

**`git push` says "rejected" or "fetch first"**
Someone pushed before you. Just do:

```
git pull
git push
```

**`git pull` says "CONFLICT"**
Two people changed the same lines. Open the file named in the message. You will see:

```
<<<<<<< HEAD
your version
=======
your teammate's version
>>>>>>> ...
```

Keep the right code, delete the `<<<<<<<`, `=======` and `>>>>>>>` lines, then:

```
git add .
git commit -m "Fix conflict"
git push
```

If you're not sure, ask the teammate who wrote the other version.

**"What did I change?"**

```
git status
```

shows which files you changed. It's always safe to run.
