# stress run only: every Python process (the test process and each pool worker) dumps all stacks and exits if alive 60 s
import faulthandler, sys
faulthandler.enable()
faulthandler.dump_traceback_later(60, exit=True)
