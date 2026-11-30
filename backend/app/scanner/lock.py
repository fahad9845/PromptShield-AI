"""Process-level ownership prevents a second worker from interrupting live scans."""


class ScannerLock:
    def __init__(self, database_path):
        self.path = database_path.with_name(database_path.name + "-scanner.lock")
        self.file = None

    def acquire(self):
        import os

        self.file = self.path.open("a+b")
        if self.file.tell() == 0:
            self.file.write(b"0")
            self.file.flush()
        self.file.seek(0)
        try:
            if os.name == "nt":
                import msvcrt
                msvcrt.locking(self.file.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(self.file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            self.file.close()
            self.file = None
            raise RuntimeError("Another scanner owns this database. Run a single API worker per database.") from None

    def release(self):
        if self.file is not None:
            self.file.close()
            self.file = None
