// Package startup runs independent startup work without reordering its results.
package startup

import "sync"

// For runs work once per index and joins all workers. Limits below two run
// serially. Callers can apply side effects in index order after the join.
func For(n, limit int, work func(int)) {
	if n <= 0 {
		return
	}
	if limit <= 1 || n == 1 {
		for i := range n {
			work(i)
		}
		return
	}
	var workers sync.WaitGroup
	if n <= limit {
		for i := range n {
			workers.Go(func() { work(i) })
		}
	} else {
		jobs := make(chan int)
		for range limit {
			workers.Go(func() {
				for i := range jobs {
					work(i)
				}
			})
		}
		for i := range n {
			jobs <- i
		}
		close(jobs)
	}
	workers.Wait()
}

// Check returns the first error in input order, not completion order.
func Check(n, limit int, check func(int) error) error {
	if n <= 0 {
		return nil
	}
	errs := make([]error, n)
	For(n, limit, func(i int) { errs[i] = check(i) })
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return nil
}
