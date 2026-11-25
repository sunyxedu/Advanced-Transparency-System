"""Plot separate word, CPU and complete-query comparisons from the checked historical-source report."""

import argparse
import json
from pathlib import Path

import matplotlib
matplotlib.use('Agg')
from matplotlib import pyplot as plt
from matplotlib.lines import Line2D


CASES = ('go','go49152','sabre','argon')
LABELS = ('Go 262,144','Go 49,152','Sabre 8,192','Argon 24,576')
STYLES = {'published-splice':('Splice peaks','#0072B2','o'),
          'published-perfect':('Perfect peaks','#666666','s'),
          'published-patricia':('Patricia peaks','#00845A','^'),
          'published-avl-batched':('AVL by runs','#A14E80','X'),
          'single-cap2':('One root, height +2','#CC681D','D')}


def plot(source,output):
    data = json.loads(source.read_bytes())
    plt.rcParams.update({'font.size':10,'axes.titlesize':11,'pdf.fonttype':42,'axes.spines.top':False,
                         'axes.spines.right':False,'axes.spines.left':False})
    fig,axes = plt.subplots(1,3,figsize=(10.6,3.65),sharey=True)
    panels = [
        ('Materialized directory','Proper nodes / lower bound',tuple(STYLES)[:4],
         lambda d,m:d['actual_layouts'][m]['proper']/d['forced_adjacencies']),
        ('Cold update audit','CPU / perfect-layout CPU',tuple(STYLES)[:4],
         lambda d,m:d['actual_layouts'][m]['matched_checker_cpu_seconds']/
                    d['actual_layouts']['published-perfect']['matched_checker_cpu_seconds']),
        ('Complete historical queries','Bytes / cumulative VIndex bytes',('published-splice','single-cap2'),
         lambda d,m:d['actual_layouts'][m]['complete_cold_window_bytes']/d['prior_cumulative']['complete_cold_window_bytes']),
    ]
    for ax,(title,label,modes,value) in zip(axes,panels,strict=True):
        ax.axvline(1,color='#444444',linestyle='--',linewidth=0.9,zorder=0)
        for i,m in enumerate(modes):
            _,color,marker = STYLES[m]
            y = [j+(i-(len(modes)-1)/2)*.105 for j in range(len(CASES))]
            ax.scatter([value(data[c],m) for c in CASES],y,s=33,c=color,marker=marker,zorder=3)
        ax.set_title(title,pad=9,fontweight='bold')
        ax.set_xlabel(label)
        ax.set_yticks(range(len(CASES)),LABELS)
        ax.set_ylim(len(CASES)-.5,-.5)
        ax.tick_params(axis='y',length=0)
        ax.grid(axis='y',color='#d9d9d9',linewidth=.6,zorder=0)
        ax.margins(x=.13)
    handles = [Line2D([],[],color=c,marker=m,linestyle='None',markersize=6,label=s) for s,c,m in STYLES.values()]
    fig.legend(handles=handles,loc='lower center',ncol=5,frameon=False,bbox_to_anchor=(.5,.055),
               handletextpad=.3,columnspacing=1.1)
    fig.text(.5,.018,'CPU uses the same eligible updates within each source (2, 32, 32, 32). Query bytes include signed heads and returned raw records.',
             ha='center',fontsize=8,color='#494949')
    fig.subplots_adjust(left=.12,right=.986,top=.88,bottom=.295,wspace=.25)
    for suffix in ('.pdf','.png'):
        fig.savefig(output.with_suffix(suffix),dpi=170,bbox_inches='tight',pad_inches=.09)
    plt.close(fig)


if __name__ == '__main__':
    p = argparse.ArgumentParser()
    p.add_argument('summary',type=Path)
    p.add_argument('output',type=Path)
    args = p.parse_args()
    plot(args.summary,args.output)
