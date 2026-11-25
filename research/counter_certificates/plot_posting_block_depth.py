"""Plot the verified two-key construction and physical archives at original issuance dates."""

import argparse
import json
from pathlib import Path

import matplotlib
matplotlib.use('Agg')
from matplotlib import pyplot as plt


def read(path):
    return json.loads(path.read_bytes())


def plot(folder):
    plt.rcParams.update({'font.size':10,'axes.spines.top':False,'axes.spines.right':False,'pdf.fonttype':42})
    fig,(a,b) = plt.subplots(1,2,figsize=(10.3,3.7),gridspec_kw={'width_ratios':[1,1.25]})
    grids = read(folder/'two-key-grid.json')['grids']
    local = Path('tmp/local-one-height-2026-11-25')
    for method,name,color,mark in (('perfect','Minimum height','#4a5561','s'),
                                   ('reused-posting-block','Posting blocks, height +1','#006e9d','o'),
                                   ('local','Fewest joins, height +1','#c06017','^')):
        points = [r for r in grids if method != 'local' or (local/f'grid-{r["height"]}.json').exists()]
        values = [read(local/f'grid-{r["height"]}.json')['issued_nodes'] if method == 'local' else
                  r['policies'][method]['actual_maximal_peak_nodes'] for r in points]
        a.plot([r['height'] for r in points],[v/r['n'] for v,r in zip(values,points,strict=True)],
               marker=mark,color=color,label=name)
    a.set_xlabel('Number of occurrences')
    a.set_ylabel('Distinct issued internal nodes / occurrence')
    a.set_xticks([r['height'] for r in grids],[f'$2^{{{r["height"]}}}$' for r in grids])
    a.set_title('Two-key construction',fontweight='bold')
    a.legend(facecolor='white',edgecolor='none',framealpha=1,fontsize=8,loc='upper left')
    cases = [('go144','Go 144'),('sabre464','Sabre 464'),('sabre','Sabre 8,192'),('go49152','Go 49,152'),
             ('argon','Argon 24,576'),('go','Go 262,144')]
    reports = [read(folder/'reuse'/case/'report.json') for case,_ in cases]
    for i,(name,color,mark,metric) in enumerate((
            ('Posting blocks, height +1','#006e9d','o',lambda d:d['issued_bytes']),
            ('Fewest joins, height +1','#c06017','^',lambda d:read(local/d['case']/'report.json')['issued_bytes']),
            ('Uncapped splice','#00815d','s',lambda d:d['controls']['published-splice']['auxiliary_bytes']),
            ('Patricia','#985680','D',lambda d:d['controls']['published-patricia']['auxiliary_bytes']))):
        values = [metric(d)/d['controls']['published-perfect']['auxiliary_bytes'] for d in reports]
        b.scatter(values,[j+(i-1.5)*.14 for j in range(len(cases))],label=name,color=color,marker=mark,s=28,zorder=3)
    b.axvline(1,color='#65707b',ls='--',lw=.9,zorder=0)
    b.set_yticks(range(len(cases)),[label for _,label in cases])
    b.invert_yaxis()
    b.set_title('Original issuance dates',fontweight='bold')
    b.set_xlabel('Physical directory bytes / minimum-height bytes')
    b.legend(frameon=False,fontsize=8,loc='lower right',bbox_to_anchor=(1,-.42),ncol=2)
    a.grid(axis='y',linewidth=.6,color='#dedede')
    b.grid(axis='y',linewidth=.6,color='#dedede')
    fig.subplots_adjust(left=.075,right=.985,wspace=.43,top=.87,bottom=.27)
    for suffix in ('pdf','png'):
        fig.savefig(folder/('depth-and-storage.'+suffix),bbox_inches='tight',dpi=165)
    plt.close(fig)


if __name__ == '__main__':
    cli = argparse.ArgumentParser()
    cli.add_argument('folder',type=Path)
    plot(cli.parse_args().folder)
