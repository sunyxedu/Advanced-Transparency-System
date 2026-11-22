"""Export immutable repair generations and open requested old sheets without loading normalized rows."""

from array import array
from contextlib import ExitStack
from os import pread,replace
from pathlib import Path
from tempfile import mkdtemp,NamedTemporaryFile
import shutil,struct

from disk_prefix_moments import Packed,save,little
from packed_digit_runs import require


def publish(store,directory):
    directory=Path(directory);directory.mkdir(parents=True,exist_ok=True)
    generation=Path(mkdtemp(dir=directory,prefix='generation-'))
    name=None
    try:
        for i,a in enumerate(store.tags):save(a,generation/('tag-'+str(i)))
        save(store.data,generation/'payload')
        with (generation/'offsets').open('wb') as f:little(array('Q',store.offsets)).tofile(f)
        with NamedTemporaryFile(dir=directory,delete=False) as f:
            name=f.name;f.write(generation.name.encode('ascii'))
        replace(name,directory/'current');name=None
    except BaseException:
        if name is not None:Path(name).unlink(missing_ok=True)
        shutil.rmtree(generation);raise
    return generation


class Stored:
    def __init__(self,directory):
        directory=Path(directory);self.stack=ExitStack()
        try:
            id=(directory/'current').read_text()
            require(id.startswith('generation-') and Path(id).name==id,'invalid published repair generation')
            root=directory/id;self.tags=[self.stack.enter_context(Packed(root/('tag-'+str(i)))) for i in range(5)]
            self.data=self.stack.enter_context(Packed(root/'payload'))
            self.offsets=self.stack.enter_context((root/'offsets').open('rb'));self.size=self.tags[0].n
            require(all(a.n==self.size for a in self.tags) and (root/'offsets').stat().st_size==8*(self.size+1) and
                    self.offset(0)==0 and self.offset(self.size)==self.data.n,'inconsistent original repair generation')
        except BaseException:
            self.stack.close();raise

    def offset(self,n):
        require(0<=n<=self.size,'unavailable original cutoff')
        value=struct.unpack('<Q',pread(self.offsets.fileno(),8,8*n))[0]
        require(value<=self.data.n,'invalid original payload extent')
        return value

    def sheet(self,n,*,location,lanes,payload):
        require(0<=lanes<=len(self.tags) and 0<=payload<=self.offset(n),'impossible requested repair extent')
        return dict(tags=[list(a.prefix(n,location)[0]) for a in self.tags[:lanes]],
                    payload=list(self.data.prefix(self.offset(n),payload)[0]))

    def __enter__(self):return self
    def __exit__(self,*exc):self.stack.close()
